//! Public-API `git::import` unit tests relocated from `src/git/import.rs`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::process::Command;

use pqvcs_cli::error::CliError;
use pqvcs_cli::git::import::import;
use pqvcs_cli::ops::record;
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::state::{Entry, PathState, WcRecord, WcState};
use pqvcs_cli_test_support::common::lib_fixture::{
    apply_to_command, fake_git, fixture, init, isolate_git_env, real_git, root, EnvGuard, Fixture,
};
use pqvcs_cli_test_support::common::trimmed_text as text;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitObjectType, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

fn store<T: Canonical>(repo: &Repo, value: &T) -> Result<ObjectId, CliError> {
    let bytes = value.encode()?;
    Ok(repo.store().put(&bytes)?)
}

fn flatten_tree(
    repo: &Repo,
    tree_id: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    let tree = Tree::decode(&repo.store().get(tree_id)?).unwrap();
    for entry in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        if entry.kind == EntryKind::Directory {
            if let Ok(bytes) = repo.store().get(&entry.target) {
                if let Ok(sub) = Tree::decode(&bytes) {
                    if !sub.entries().is_empty() {
                        flatten_tree(repo, &entry.target, &path, out)?;
                        continue;
                    }
                }
            }
        }
        out.insert(
            path,
            Entry {
                kind: entry.kind,
                target: entry.target.clone(),
            },
        );
    }
    Ok(())
}

fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn git_stdin(root: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut command = Command::new(pqvcs_cli_test_support::common::git::git_executable());
    apply_to_command(&mut command);
    let mut child = command
        .current_dir(root)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn read_head_oid(root: &std::path::Path) -> String {
    let git_dir = root.join(".git");
    if let Ok(head) = fs::read_to_string(git_dir.join("HEAD")) {
        if let Some(ref_path) = head.trim().strip_prefix("ref: ") {
            if let Ok(oid) = fs::read_to_string(git_dir.join(ref_path)) {
                let oid = oid.trim();
                if (oid.len() == 40 || oid.len() == 64)
                    && oid.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return oid.to_owned();
                }
            }
        }
    }
    text(&git(root, &["rev-parse", "HEAD"]))
}

fn commit_empty(f: &Fixture, message: &str) -> String {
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
    read_head_oid(&root)
}

fn import_now(f: &mut Fixture) {
    import(&f.repo, &mut f.idx, f.device).unwrap();
}

fn latest_sync(f: &Fixture) -> GitSyncRecord {
    let ids = pqvcs_cli_test_support::common::git::git_sync_ids(&f.idx);
    let id = ids.last().unwrap();
    GitSyncRecord::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn object<T: Canonical>(f: &Fixture, id: &ObjectId) -> T {
    T::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn current_view(f: &Fixture) -> View {
    object(f, f.idx.current_view().unwrap())
}

fn change(f: &Fixture, id: &ObjectId) -> Change {
    object(f, id)
}

fn flat(f: &Fixture, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
    let mut out = BTreeMap::new();
    flatten_tree(&f.repo, tree, b"", &mut out).unwrap();
    out
}

fn start_repo(name: &str) -> (Fixture, EnvGuard) {
    let _ = name;
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &f._dir.0);
    env.remove("ORD_GIT");
    init(&mut f);
    init_git(&f);
    (f, env)
}

fn save_repo_side(f: &mut Fixture, tag: u8) -> ObjectId {
    let parent = branch_revision(f, b"main");
    let tree = store(&f.repo, &Tree::empty()).unwrap();
    let tip = store(
        &f.repo,
        &Change {
            id: ChangeId([tag; 16]),
            parents: vec![parent],
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!("ord side {tag}\n").into_bytes(),
            time: 1,
        },
    )
    .unwrap();
    let wc = store(
        &f.repo,
        &Change {
            id: ChangeId([tag.wrapping_add(80); 16]),
            parents: vec![tip.clone()],
            predecessors: Vec::new(),
            tree,
            description: b"working copy\n".to_vec(),
            time: 1,
        },
    )
    .unwrap();
    let view = View::new(wc, vec![(b"main".to_vec(), tip.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SAVE,
        &view,
        &[tip.clone(), view.working_copy.clone()],
        None,
    )
    .unwrap();
    tip
}

fn save_repo_side_preserving_branches(f: &mut Fixture, tag: u8) -> ObjectId {
    let parent = branch_revision(f, b"main");
    let mut branches: Vec<(Vec<u8>, ObjectId)> = current_view(f)
        .branches()
        .iter()
        .map(|(name, revision)| (name.clone(), revision.clone()))
        .collect();
    let tree = store(&f.repo, &Tree::empty()).unwrap();
    let tip = store(
        &f.repo,
        &Change {
            id: ChangeId([tag.wrapping_add(40); 16]),
            parents: vec![parent],
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!(
                "ord side {tag}
"
            )
            .into_bytes(),
            time: 1,
        },
    )
    .unwrap();
    let wc = store(
        &f.repo,
        &Change {
            id: ChangeId([tag.wrapping_add(120); 16]),
            parents: vec![tip.clone()],
            predecessors: Vec::new(),
            tree,
            description: b"working copy
"
            .to_vec(),
            time: 1,
        },
    )
    .unwrap();
    for (name, revision) in &mut branches {
        if name == b"main" {
            *revision = tip.clone();
        }
    }
    let view = View::new(wc, branches).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SAVE,
        &view,
        &[tip.clone(), view.working_copy.clone()],
        None,
    )
    .unwrap();
    tip
}

fn commit_with_tree(root: &std::path::Path, tree: &str, parent: &str, message: &str) -> String {
    text(&git(
        root,
        &["commit-tree", tree, "-p", parent, "-m", message],
    ))
}

fn commit_tree(f: &Fixture, parent: &str, message: &str) -> String {
    let root = root(f);
    let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
    commit_with_tree(&root, &tree, parent, message)
}

fn branch_revision(f: &Fixture, branch: &[u8]) -> ObjectId {
    current_view(f)
        .branches()
        .iter()
        .find(|(name, _)| name == branch)
        .map(|(_, revision)| revision.clone())
        .unwrap()
}

fn mapped_git(f: &Fixture, revision: &ObjectId) -> String {
    let mapping = pqvcs_cli::git::mapping::load(&f.repo, &f.idx).unwrap();
    hex::encode(mapping.git_for_revision(revision).unwrap().bytes())
}

fn init_git_at(root: &std::path::Path) {
    git(root, &["init", "--template=", "-q", "-b", "main"]);
    pqvcs_cli_test_support::common::git::append_git_config_at(
        root,
        "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n",
    );
}

fn init_git(f: &Fixture) {
    init_git_at(&root(f));
}

#[test]
fn colocation_imports_a_tip_at_another_tips_parent() {
    let (mut f, _env) = start_repo("tip-at-parent");
    let root = root(&f);
    let parent = commit_empty(&f, "parent");
    let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
    // The walk visits roots in sorted order; make the child sort first so
    // it reaches `release`'s tip as an ancestor before `release` itself.
    let child = (0..)
        .map(|n| commit_with_tree(&root, &tree, &parent, &format!("child {n}")))
        .find(|child| *child < parent)
        .unwrap();
    git(&root, &["update-ref", "refs/heads/main", &child]);
    git(&root, &["update-ref", "refs/heads/release", &parent]);
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let main = branch_revision(&f, b"main");
    let release = branch_revision(&f, b"release");
    assert_eq!(mapped_git(&f, &main), child);
    assert_eq!(mapped_git(&f, &release), parent);
    assert_eq!(change(&f, &main).parents, vec![release]);
}

#[test]
fn shallow_fetch_imports_up_to_the_declared_boundary() {
    let (mut f, _env) = start_repo("shallow");
    let root = root(&f);
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    init_git_at(&source);
    let commit = |message: &str| {
        git(
            &source,
            &[
                "-c",
                "maintenance.auto=false",
                "commit",
                "--allow-empty",
                "-qm",
                message,
            ],
        );
        read_head_oid(&source)
    };
    commit("s1");
    let first = commit("s2");
    let url = format!("file://{}", source.display());
    git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
    git(&root, &["update-ref", "refs/heads/main", &first]);
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    commit("s3");
    let tip = commit("s4");
    git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
    git(&root, &["update-ref", "refs/heads/main", &tip]);
    import_now(&mut f);

    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 1);
    let record: GitCommitRecord = object(&f, &sync.commits[0]);
    assert_eq!(hex::encode(record.id.bytes()), tip);
    let parsed = parse_commit_body(record.id.format(), &record.body).unwrap();
    assert_eq!(parsed.parents.len(), 1, "the raw body keeps its parent");
    assert!(change(&f, &record.revision).parents.is_empty());
}

#[test]
fn missing_parent_outside_a_shallow_boundary_still_fails() {
    let (mut f, _env) = start_repo("missing-parent");
    let root = root(&f);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
    let body = format!(
        "tree {tree}\nparent {}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\n\norphan\n",
        "1".repeat(40)
    );
    let commit = text(&git_stdin(
        &root,
        &[
            "hash-object",
            "-t",
            "commit",
            "-w",
            "--stdin",
            "--literally",
        ],
        body.as_bytes(),
    ));
    git(&root, &["update-ref", "refs/heads/main", &commit]);
    let error = import(&f.repo, &mut f.idx, f.device).unwrap_err();
    assert!(
        matches!(error, CliError::GitData("Git commit is missing")),
        "{error:?}"
    );
}

#[test]
fn replacement_refs_do_not_change_imported_commit_bodies() {
    let (mut f, _env) = start_repo("replace");
    let root = root(&f);
    fs::write(root.join(".gitattributes"), b"version.txt ident\n").unwrap();
    fs::write(root.join("version.txt"), b"$Id$\n").unwrap();
    git(&root, &["add", ".gitattributes", "version.txt"]);
    let original = commit_empty(&f, "original");
    let original_blob = text(&git(&root, &["rev-parse", "HEAD:version.txt"]));
    let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
    let replacement = text(&git(&root, &["commit-tree", &tree, "-m", "replacement"]));
    assert_ne!(original, replacement);
    git(&root, &["replace", &original, &replacement]);
    let replacement_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"replacement blob\n",
    ));
    git(&root, &["replace", &original_blob, &replacement_blob]);
    let displayed = git(&root, &["cat-file", "commit", &original]);
    assert!(
        String::from_utf8_lossy(&displayed).contains("replacement"),
        "test setup did not make Git display the replacement"
    );

    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 1);
    let record: GitCommitRecord = object(&f, &sync.commits[0]);
    assert_eq!(hex::encode(record.id.bytes()), original);
    assert_eq!(
        pqvcs_kernel::git::git_object_id(record.id.format(), GitObjectType::Commit, &record.body,),
        record.id
    );
    let body = String::from_utf8_lossy(&record.body);
    assert!(body.contains("original"), "{body}");
    assert!(!body.contains("replacement"), "{body}");
    let imported = change(&f, &record.revision);
    let flat = flat(&f, &imported.tree);
    let version =
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"version.txt".as_slice()].target)
            .unwrap();
    assert_eq!(version, format!("$Id: {original_blob} $\n").into_bytes());
}

#[test]
fn removed_required_filter_does_not_block_the_childs_import() {
    let (mut f, _env) = start_repo("obsolete-filter");
    let root = root(&f);
    fs::write(root.join(".gitattributes"), b"secret filter=reject\n").unwrap();
    fs::write(root.join("secret"), b"ciphertext\n").unwrap();
    git(&root, &["config", "filter.reject.clean", "cat"]);
    git(&root, &["config", "filter.reject.smudge", "cat"]);
    git(&root, &["config", "filter.reject.required", "true"]);
    git(&root, &["add", ".gitattributes", "secret"]);
    commit_empty(&f, "parent with required filter");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    fs::write(root.join(".gitattributes"), b"").unwrap();
    fs::write(root.join("secret"), b"plaintext\n").unwrap();
    git(&root, &["add", ".gitattributes", "secret"]);
    commit_empty(&f, "child removes the filter");
    git(&root, &["config", "filter.reject.smudge", "false"]);

    import_now(&mut f);
    let record: GitCommitRecord = object(&f, latest_sync(&f).commits.last().unwrap());
    let imported = change(&f, &record.revision);
    let flat = flat(&f, &imported.tree);
    let secret =
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"secret".as_slice()].target).unwrap();
    assert_eq!(secret, b"plaintext\n");
}

#[test]
fn head_move_keeps_foreign_only_directories_in_the_working_copy_tree() {
    let (mut f, _env) = start_repo("head-move-foreign-dir");
    let root = root(&f);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"foreign bytes\n",
    ));
    git(
        &root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob},docs/ord~1/data"),
        ],
    );
    commit_empty(&f, "foreign-only directory");
    git(&root, &["reset", "-q", "--hard", "HEAD"]);
    import_now(&mut f);

    let view = current_view(&f);
    let working = change(&f, &view.working_copy);
    let working_flat = flat(&f, &working.tree);
    let docs = working_flat
        .get(b"docs".as_slice())
        .expect("foreign-only docs directory");
    assert_eq!(docs.kind, EntryKind::Directory);
    let docs_tree: Tree = object(&f, &docs.target);
    assert!(docs_tree.entries().is_empty());
    let scan = pqvcs_cli::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
    assert!(
        scan.changed.is_none(),
        "foreign-only directory marker must not be shadowed by an empty snapshot"
    );

    fs::write(root.join(".gitignore"), b"/docs\n").unwrap();
    fs::remove_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs"), b"ignored replacement\n").unwrap();
    let scan = pqvcs_cli::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let (_, revision) = scan
        .changed
        .expect("the ignore rule itself is a working-copy change");
    let scanned = change(&f, &revision);
    let scanned_flat = flat(&f, &scanned.tree);
    assert_eq!(
        scanned_flat[b"docs".as_slice()].kind,
        EntryKind::Directory,
        "an ignored file replacing the marker must not become tracked"
    );
}

#[test]
fn pruned_displaced_tip_does_not_block_the_head_move_import() {
    let (mut f, _env) = start_repo("head-move-pruned-tip");
    let root = root(&f);
    fs::write(root.join("note.txt"), b"first\n").unwrap();
    git(&root, &["add", "note.txt"]);
    let first = commit_empty(&f, "first");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    fs::write(root.join("note.txt"), b"second\n").unwrap();
    git(&root, &["add", "note.txt"]);
    let second = commit_empty(&f, "second");
    import_now(&mut f);

    git(&root, &["reset", "-q", "--hard", &first]);
    git(
        &root,
        &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
    );
    let missing = real_git(&root, &["cat-file", "-e", &second]);
    assert!(!missing.status.success(), "git gc did not prune {second}");

    import_now(&mut f);
    let main = branch_revision(&f, b"main");
    let target = change(&f, &main);
    let view = current_view(&f);
    let working = change(&f, &view.working_copy);
    assert_eq!(working.tree, target.tree);
}

#[test]
fn reused_directories_keep_the_parents_foreign_entries() {
    let (mut f, _env) = start_repo("foreign-reuse");
    let root = root(&f);
    let readme = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"readme",
    ));
    let data = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"data",
    ));
    for (oid, path) in [
        (readme.as_str(), "docs/readme"),
        (data.as_str(), "docs/ord~1/data"),
    ] {
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{oid},{path}"),
            ],
        );
    }
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let base: GitCommitRecord = object(&f, &latest_sync(&f).commits[0]);
    let docs_alias: Vec<Vec<u8>> = base
        .foreign_entries()
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(docs_alias, vec![b"docs/ord~1".to_vec()]);

    fs::write(root.join("top"), b"top").unwrap();
    git(&root, &["add", "top"]);
    commit_empty(&f, "root file only");
    fs::write(root.join("other"), b"other").unwrap();
    git(&root, &["add", "other"]);
    commit_empty(&f, "another root file");
    import_now(&mut f);
    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 2);
    for id in &sync.commits {
        let record: GitCommitRecord = object(&f, id);
        assert_eq!(record.foreign_entries(), base.foreign_entries());
    }

    git(&root, &["rm", "-q", "--cached", "-r", "docs/ord~1"]);
    commit_empty(&f, "remove the alias");
    import_now(&mut f);
    let record: GitCommitRecord = object(&f, latest_sync(&f).commits.last().unwrap());
    assert!(record.foreign_entries().is_empty());
}

#[test]
fn delegated_smudge_uses_the_imported_commits_attributes() {
    let (mut f, _env) = start_repo("smudge-attributes");
    let root = root(&f);
    fs::write(root.join("version.txt"), b"$Id$\n").unwrap();
    git(&root, &["add", "version.txt"]);
    commit_empty(&f, "main");
    let version = text(&git(&root, &["rev-parse", "HEAD:version.txt"]));
    let attrs = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"version.txt ident\n",
    ));
    let listing =
        format!("100644 blob {attrs}\t.gitattributes\n100644 blob {version}\tversion.txt\n");
    let tree = text(&git_stdin(&root, &["mktree"], listing.as_bytes()));
    let release = text(&git(&root, &["commit-tree", &tree, "-m", "release"]));
    git(&root, &["update-ref", "refs/heads/release", &release]);
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let file = |branch: &[u8]| {
        let revision = current_view(&f)
            .branches()
            .iter()
            .find(|(name, _)| name == branch)
            .map(|(_, revision)| revision.clone())
            .unwrap();
        let tree = flat(&f, &change(&f, &revision).tree);
        pqvcs_kernel::chunk::read_file(f.repo.store(), &tree[b"version.txt".as_slice()].target)
            .unwrap()
    };
    assert_eq!(file(b"main"), b"$Id$\n");
    assert_eq!(file(b"release"), format!("$Id: {version} $\n").into_bytes());
    assert!(!f.repo.dir().join("git").join("attributes").exists());
}

#[test]
fn change_id_comes_from_the_working_copy_then_a_valid_header_wins() {
    let (mut f, _env) = start_repo("change-id");
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let wc_id = change(&f, &current_view(&f).working_copy).id;

    commit_empty(&f, "child");
    import_now(&mut f);
    let sync = latest_sync(&f);
    let record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
    assert_eq!(change(&f, &record.revision).id, wc_id);

    let root = root(&f);
    let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
    let parent = text(&git(&root, &["rev-parse", "HEAD"]));
    let body = format!(
        "tree {tree}\nparent {parent}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\nord-change {}\n\nheader wins\n",
        "z".repeat(32)
    );
    let commit = text(&git_stdin(
        &root,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        body.as_bytes(),
    ));
    git(&root, &["update-ref", "refs/heads/main", &commit]);
    import_now(&mut f);
    let sync = latest_sync(&f);
    let record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
    assert_eq!(change(&f, &record.revision).id, ChangeId([0; 16]));
    assert_eq!(change(&f, &record.revision).time, 100_000);
}

#[test]
fn wc_state_special_records_survive_only_entries_the_new_tree_shares() {
    let (mut f, _env) = start_repo("wc-state");
    let root = root(&f);
    fs::write(root.join("same"), b"same").unwrap();
    fs::write(root.join("changed"), b"before").unwrap();
    git(&root, &["add", "same", "changed"]);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let working = change(&f, &current_view(&f).working_copy);
    let parent = change(&f, &working.parents[0]);
    let before = flat(&f, &parent.tree);
    let mut state = WcState::new(1);
    for path in [b"same".as_slice(), b"changed".as_slice()] {
        state.records.insert(
            path.to_vec(),
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: before[path].clone(),
                    reason: b"test".to_vec(),
                },
                size: 1,
                mtime_ns: 1,
                fingerprint: None,
            },
        );
    }
    state.save(&f.repo).unwrap();

    fs::write(root.join("changed"), b"after").unwrap();
    git(&root, &["add", "changed"]);
    commit_empty(&f, "move head");
    import_now(&mut f);
    let state = WcState::load(&f.repo).unwrap();
    assert!(state.records.contains_key(b"same".as_slice()));
    assert!(!state.records.contains_key(b"changed".as_slice()));
}

#[test]
fn equal_observed_state_records_nothing_and_does_not_start_git() {
    let (mut f, mut env) = start_repo("no-process");
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let operations = f.idx.ops().len();
    let marker = root(&f).join("git-started");
    let unix = format!(
        "#!/bin/sh\necho started >> '{}'\nexit 1\n",
        marker.display()
    );
    let windows = format!(
        "@echo off\r\necho started>>\"{}\"\r\nexit /b 1\r\n",
        marker.display()
    );
    let bin_dir =
        pqvcs_cli_test_support::common::lib_fixture::GitTestDir::new_executable("import-no-start");
    let fake = fake_git(bin_dir.path(), "git-no-start", &unix, &windows);
    env.set("ORD_GIT", &fake);
    import_now(&mut f);
    assert_eq!(f.idx.ops().len(), operations);
    assert!(
        !marker.exists(),
        "import started Git although nothing changed"
    );
}

#[test]
fn drift_parks_the_git_side_and_export_names_it() {
    let (mut f, _env) = start_repo("drift-parks");
    let root = root(&f);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let git_side = commit_empty(&f, "git side");
    let ord_side = save_repo_side(&mut f, 41);

    import_now(&mut f);

    let view = current_view(&f);
    assert_eq!(
        view.branches()
            .iter()
            .find(|(name, _)| name == b"main")
            .map(|(_, revision)| revision),
        Some(&ord_side)
    );
    let parked_revision = branch_revision(&f, b"parked:main:1");
    assert_eq!(mapped_git(&f, &parked_revision), git_side);
    assert!(
        view.branches()
            .iter()
            .all(|(name, _)| name != b"parked:HEAD:1"),
        "the parked branch reaches the Git-side HEAD commit"
    );

    let mapping = pqvcs_cli::git::mapping::load(&f.repo, &f.idx).unwrap();
    pqvcs_cli::git::sync::export(&f.repo, &mut f.idx, f.device, &mapping).unwrap();
    assert_eq!(
        text(&git(&root, &["rev-parse", "refs/ord/parked/main/1"])),
        git_side
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"main")),
        text(&git(&root, &["rev-parse", "refs/heads/main"]))
    );
}

#[test]
fn deleting_the_only_park_does_not_hide_drift_to_its_commit() {
    let (mut f, _env) = start_repo("deleted-park-drift");
    let root = root(&f);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let git_side = commit_empty(&f, "git side");
    save_repo_side(&mut f, 51);
    import_now(&mut f);
    // Use enough equivalent parks that the old unordered iteration is
    // overwhelmingly likely to leave at least one of them after `main`.
    // A single park makes the old failure depend entirely on HashSet's
    // randomized iteration order.
    let mut create_refs = String::new();
    for n in 2..=64 {
        writeln!(create_refs, "update refs/ord/parked/main/{n} {git_side}").unwrap();
    }
    git_stdin(&root, &["update-ref", "--stdin"], create_refs.as_bytes());
    import_now(&mut f);
    let mapping = pqvcs_cli::git::mapping::load(&f.repo, &f.idx).unwrap();
    pqvcs_cli::git::sync::export(&f.repo, &mut f.idx, f.device, &mapping).unwrap();
    assert_eq!(
        text(&git(&root, &["rev-parse", "refs/ord/parked/main/1"])),
        git_side
    );

    save_repo_side_preserving_branches(&mut f, 52);
    git(&root, &["update-ref", "refs/heads/main", &git_side]);
    let mut delete_refs = String::new();
    for n in 1..=64 {
        writeln!(delete_refs, "delete refs/ord/parked/main/{n}").unwrap();
    }
    git_stdin(&root, &["update-ref", "--stdin"], delete_refs.as_bytes());
    import_now(&mut f);

    let view = current_view(&f);
    for n in 1..=16 {
        let branch = format!("parked:main:{n}").into_bytes();
        assert!(
            view.branches().iter().all(|(name, _)| name != &branch),
            "the deleted parked ref's branch is still removed"
        );
    }
    let parked_revision = branch_revision(&f, b"parked:main:65");
    assert_eq!(
        mapped_git(&f, &parked_revision),
        git_side,
        "the displaced Git commit gets a fresh park after its only old park is deleted"
    );
}

#[test]
fn deleting_a_parked_ref_removes_only_its_branch() {
    let (mut f, _env) = start_repo("delete-parked");
    let root = root(&f);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    commit_empty(&f, "git side");
    save_repo_side(&mut f, 42);
    import_now(&mut f);
    let parked_revision = branch_revision(&f, b"parked:main:1");
    let mapping = pqvcs_cli::git::mapping::load(&f.repo, &f.idx).unwrap();
    pqvcs_cli::git::sync::export(&f.repo, &mut f.idx, f.device, &mapping).unwrap();

    git(&root, &["update-ref", "-d", "refs/ord/parked/main/1"]);
    import_now(&mut f);

    assert!(current_view(&f)
        .branches()
        .iter()
        .all(|(name, _)| name != b"parked:main:1"));
    let _: Change = object(&f, &parked_revision);
}

#[test]
fn detached_head_drift_parks_a_commit_no_branch_reaches() {
    let (mut f, _env) = start_repo("head-drift");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    save_repo_side(&mut f, 43);
    let detached = commit_tree(&f, &base, "detached git side");
    git(&root, &["checkout", "-q", "--detach", &detached]);

    import_now(&mut f);

    let parked_revision = branch_revision(&f, b"parked:HEAD:1");
    assert_eq!(mapped_git(&f, &parked_revision), detached);
}

#[test]
fn attribute_probe_applies_unchanged_ancestor_gitattributes_to_modified_descendant() {
    let (mut f, _env) = start_repo("probe-ancestor-attrs");
    let root = root(&f);
    fs::create_dir_all(root.join("pkg/deep/nested")).unwrap();
    fs::write(root.join("pkg/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\nc\n").unwrap();
    git(&root, &["add", "pkg/deep/nested/file.txt"]);
    commit_empty(&f, "modify deep file");
    import_now(&mut f);

    let tip = branch_revision(&f, b"main");
    let tip_flat = flat(&f, &change(&f, &tip).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &tip_flat[b"pkg/deep/nested/file.txt".as_slice()].target,
        )
        .unwrap(),
        b"a\r\nb\r\nc\r\n"
    );
}

#[test]
fn attribute_probe_applies_gitattributes_for_renamed_directory() {
    let (mut f, _env) = start_repo("probe-renamed-dir");
    let root = root(&f);
    fs::create_dir_all(root.join("old_dir")).unwrap();
    fs::write(
        root.join("old_dir/.gitattributes"),
        b"*.txt text eol=crlf\n",
    )
    .unwrap();
    fs::write(root.join("old_dir/doc.txt"), b"line1\nline2\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    git(&root, &["mv", "old_dir", "new_dir"]);
    commit_empty(&f, "rename dir");
    import_now(&mut f);

    let tip = branch_revision(&f, b"main");
    let tip_flat = flat(&f, &change(&f, &tip).tree);
    assert!(!tip_flat.contains_key(b"old_dir/doc.txt".as_slice()));
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &tip_flat[b"new_dir/doc.txt".as_slice()].target,
        )
        .unwrap(),
        b"line1\r\nline2\r\n"
    );
}

struct FailingSigner;

impl pqvcs_cli::keys::SignerProvider for FailingSigner {
    fn resolve(&self) -> Result<&pqvcs_cli::keys::Signer, CliError> {
        Err(CliError::Io {
            path: std::path::PathBuf::from("signer"),
            source: std::io::Error::other("injected signer failure"),
        })
    }
}

#[test]
fn failed_import_before_oplog_preserves_wc_state_across_subsequent_snapshot() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};

    let (mut f, _env) = start_repo("fail-import-snapshot");
    let root = root(&f);
    fs::write(root.join("unmat.txt"), b"unmat-v1\n").unwrap();
    fs::write(root.join("pending.txt"), b"pending-v1\n").unwrap();
    fs::write(root.join("conflict.txt"), b"conflict-v1\n").unwrap();
    git(&root, &["add", "unmat.txt", "pending.txt", "conflict.txt"]);
    commit_empty(&f, "base");
    pqvcs_cli::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let working = change(&f, &current_view(&f).working_copy);
    let before = flat(&f, &working.tree);
    let unmat_entry = before[b"unmat.txt".as_slice()].clone();
    let pending_wanted = before[b"pending.txt".as_slice()].clone();
    let conflict_target = before[b"conflict.txt".as_slice()].target.clone();

    // Advance Git HEAD on a commit that changes all three paths so filter_wc_state
    // prunes them in memory during prepare_import.
    fs::write(root.join("unmat.txt"), b"unmat-v2\n").unwrap();
    fs::write(root.join("pending.txt"), b"pending-v2\n").unwrap();
    fs::write(root.join("conflict.txt"), b"conflict-v2\n").unwrap();
    git(&root, &["add", "unmat.txt", "pending.txt", "conflict.txt"]);
    commit_empty(&f, "move head");

    // Prepare working copy and .ord/wc-state matching the pre-import view:
    // - unmat.txt is absent on disk (Unmaterialized)
    // - pending.txt holds disk-only content while wanting pending_wanted (Pending)
    // - conflict.txt holds conflict marker bytes (ConflictWritten)
    fs::remove_file(root.join("unmat.txt")).unwrap();
    let pending_disk_bytes = b"locked-disk-content\n";
    fs::write(root.join("pending.txt"), pending_disk_bytes).unwrap();
    let pending_disk_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        pending_disk_bytes,
        &ChunkerParams::default(),
    )
    .unwrap();
    let conflict_marker_bytes = b"<<<<<<< side A\nfoo\n=======\nbar\n>>>>>>> side B\n";
    fs::write(root.join("conflict.txt"), conflict_marker_bytes).unwrap();
    let conflict_written_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        conflict_marker_bytes,
        &ChunkerParams::default(),
    )
    .unwrap();

    let mut state = WcState::new(10);
    state.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: unmat_entry.clone(),
                reason: b"test".to_vec(),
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
                wanted: Some(pending_wanted.clone()),
                disk: pending_disk_id,
                reason: b"test".to_vec(),
            },
            size: pending_disk_bytes.len() as u64,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_target.clone(),
                written: Some(conflict_written_id),
            },
            size: conflict_marker_bytes.len() as u64,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.save(&f.repo).unwrap();
    let ops_before = f.idx.ops().len();

    // Inject failure between prepare_import/batch.finish() and GIT_IMPORT oplog record().
    let err = import(&f.repo, &mut f.idx, &FailingSigner).unwrap_err();
    assert!(
        matches!(err, CliError::Io { .. }),
        "expected injected signer error, got {err:?}"
    );
    assert_eq!(f.idx.ops().len(), ops_before);

    // .ord/wc-state on disk must retain all three protective records.
    let after_fail = WcState::load(&f.repo).unwrap();
    assert!(matches!(
        after_fail
            .records
            .get(b"unmat.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(matches!(
        after_fail
            .records
            .get(b"pending.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Pending { .. })
    ));
    assert!(matches!(
        after_fail
            .records
            .get(b"conflict.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::ConflictWritten { .. })
    ));

    // A subsequent snapshot on the old view must preserve all three entries instead of
    // deleting unmat.txt, dropping pending.txt's wanted entry, or falsely resolving conflict.txt.
    pqvcs_cli::wc::scan::snapshot(&f.repo, &mut f.idx, f.device).unwrap();
    let snapped_wc = change(&f, &current_view(&f).working_copy);
    let snapped_flat = flat(&f, &snapped_wc.tree);
    assert_eq!(
        snapped_flat.get(b"unmat.txt".as_slice()),
        Some(&unmat_entry),
        "Unmaterialized entry must not be silently deleted by snapshot"
    );
    assert_eq!(
        snapped_flat.get(b"pending.txt".as_slice()),
        Some(&pending_wanted),
        "Pending entry must preserve its wanted entry across snapshot"
    );
    assert_eq!(
        snapped_flat.get(b"conflict.txt".as_slice()),
        Some(&Entry {
            kind: EntryKind::Conflict,
            target: conflict_target,
        }),
        "ConflictWritten entry must remain a Conflict across snapshot"
    );
    let after_snap = WcState::load(&f.repo).unwrap();
    assert!(matches!(
        after_snap
            .records
            .get(b"unmat.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(matches!(
        after_snap
            .records
            .get(b"pending.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Pending { .. })
    ));
    assert!(matches!(
        after_snap
            .records
            .get(b"conflict.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::ConflictWritten { .. })
    ));
}
