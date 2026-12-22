use std::fs;
use std::io::Write;
use std::process::Command;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::history::{Change, EntryKind, View};

use super::*;
use crate::git::binary::test_support::{fake_git, isolate_git_env, real_git, EnvGuard};
use crate::ops::test_support::{fixture, init};
use crate::wc::state::{WcRecord, WcState};

fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out.stdout
}

fn git_stdin(root: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut command = Command::new("git");
    crate::env::apply_to_command(&mut command);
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

fn root(f: &crate::ops::test_support::Fixture) -> std::path::PathBuf {
    f._dir.0.clone()
}

fn init_git(f: &crate::ops::test_support::Fixture) {
    let root = root(f);
    git(&root, &["init", "-q"]);
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
}

fn commit_empty(f: &crate::ops::test_support::Fixture, message: &str) -> String {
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

fn import_now(f: &mut crate::ops::test_support::Fixture) {
    import(&f.repo, &mut f.idx, &f.device).unwrap();
}

fn latest_sync(f: &crate::ops::test_support::Fixture) -> GitSyncRecord {
    let id = f.idx.git_syncs().last().unwrap();
    GitSyncRecord::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn object<T: Canonical>(f: &crate::ops::test_support::Fixture, id: &ObjectId) -> T {
    T::decode(&f.repo.store().get(id).unwrap()).unwrap()
}

fn current_view(f: &crate::ops::test_support::Fixture) -> View {
    object(f, f.idx.current_view().unwrap())
}

fn change(f: &crate::ops::test_support::Fixture, id: &ObjectId) -> Change {
    object(f, id)
}

fn flat(f: &crate::ops::test_support::Fixture, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
    let mut out = BTreeMap::new();
    flatten_tree(&f.repo, tree, b"", &mut out).unwrap();
    out
}

fn start_repo(name: &str) -> (crate::ops::test_support::Fixture, EnvGuard) {
    let _ = name;
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &f._dir.0);
    env.remove("ORD_GIT");
    init(&mut f);
    init_git(&f);
    (f, env)
}

fn save_repo_side(f: &mut crate::ops::test_support::Fixture, tag: u8) -> ObjectId {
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
        &f.device,
        op_type::SAVE,
        &view,
        &[tip.clone(), view.working_copy.clone()],
        None,
    )
    .unwrap();
    tip
}

fn save_repo_side_preserving_branches(
    f: &mut crate::ops::test_support::Fixture,
    tag: u8,
) -> ObjectId {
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
        &f.device,
        op_type::SAVE,
        &view,
        &[tip.clone(), view.working_copy.clone()],
        None,
    )
    .unwrap();
    tip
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

fn commit_tree(f: &crate::ops::test_support::Fixture, parent: &str, message: &str) -> String {
    let root = root(f);
    let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
    text(&git(
        &root,
        &["commit-tree", &tree, "-p", parent, "-m", message],
    ))
}

fn branch_revision(f: &crate::ops::test_support::Fixture, branch: &[u8]) -> ObjectId {
    current_view(f)
        .branches()
        .iter()
        .find(|(name, _)| name == branch)
        .map(|(_, revision)| revision.clone())
        .unwrap()
}

fn mapped_git(f: &crate::ops::test_support::Fixture, revision: &ObjectId) -> String {
    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
    hex::encode(mapping.git_for_revision(revision).unwrap().bytes())
}

#[test]
fn colocation_imports_a_tip_at_another_tips_parent() {
    let (mut f, _env) = start_repo("tip-at-parent");
    let root = root(&f);
    let parent = commit_empty(&f, "parent");
    // The walk visits roots in sorted order; make the child sort first so
    // it reaches `release`'s tip as an ancestor before `release` itself.
    let child = (0..)
        .map(|n| commit_tree(&f, &parent, &format!("child {n}")))
        .find(|child| *child < parent)
        .unwrap();
    git(&root, &["update-ref", "refs/heads/main", &child]);
    git(&root, &["update-ref", "refs/heads/release", &parent]);
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let main = branch_revision(&f, b"main");
    let release = branch_revision(&f, b"release");
    assert_eq!(mapped_git(&f, &main), child);
    assert_eq!(mapped_git(&f, &release), parent);
    assert_eq!(change(&f, &main).parents, vec![release]);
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
fn shallow_fetch_imports_up_to_the_declared_boundary() {
    let (mut f, _env) = start_repo("shallow");
    let root = root(&f);
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q", "-b", "main"]);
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
        text(&git(&source, &["rev-parse", "HEAD"]))
    };
    commit("s1");
    let first = commit("s2");
    let url = format!("file://{}", source.display());
    git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
    git(&root, &["update-ref", "refs/heads/main", &first]);
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    let error = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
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

    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
            &format!("100644,{blob},docs/sor~1/data"),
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
    let scan = crate::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
    assert!(
        scan.changed.is_none(),
        "foreign-only directory marker must not be shadowed by an empty snapshot"
    );

    fs::write(root.join(".gitignore"), b"/docs\n").unwrap();
    fs::remove_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs"), b"ignored replacement\n").unwrap();
    let scan = crate::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
        ("100644", blob.as_str(), ".sor/in"),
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
    assert!(!flat.contains_key(b".sor/in".as_slice()));
    assert_eq!(record.foreign_entries().len(), 1);
    assert_eq!(record.foreign_entries()[0].path, b".sor");
    let warning = foreign_warning(b".sor", &record.id).unwrap();
    assert!(warning.contains(".sor"));
    assert!(warning.contains(&hex::encode(record.id.bytes())));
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
        (data.as_str(), "docs/sor~1/data"),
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
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let base: GitCommitRecord = object(&f, &latest_sync(&f).commits[0]);
    let docs_alias: Vec<Vec<u8>> = base
        .foreign_entries()
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(docs_alias, vec![b"docs/sor~1".to_vec()]);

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

    git(&root, &["rm", "-q", "--cached", "-r", "docs/sor~1"]);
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
        "tree {tree}\nparent {parent}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\nsor-change {}\n\nheader wins\n",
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    let fake = fake_git(&root(&f), "git-no-start", &unix, &windows);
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
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let git_side = commit_empty(&f, "git side");
    let sor_side = save_repo_side(&mut f, 41);

    import_now(&mut f);

    let view = current_view(&f);
    assert_eq!(
        view.branches()
            .iter()
            .find(|(name, _)| name == b"main")
            .map(|(_, revision)| revision),
        Some(&sor_side)
    );
    let parked_revision = branch_revision(&f, b"parked:main:1");
    assert_eq!(mapped_git(&f, &parked_revision), git_side);
    assert!(
        view.branches()
            .iter()
            .all(|(name, _)| name != b"parked:HEAD:1"),
        "the parked branch reaches the Git-side HEAD commit"
    );

    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
    super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
    assert_eq!(
        text(&git(&root, &["rev-parse", "refs/sor/parked/main/1"])),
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
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let git_side = commit_empty(&f, "git side");
    save_repo_side(&mut f, 51);
    import_now(&mut f);
    // Use enough equivalent parks that the old unordered iteration is
    // overwhelmingly likely to leave at least one of them after `main`.
    // A single park makes the old failure depend entirely on HashSet's
    // randomized iteration order.
    for n in 2..=64 {
        git(
            &root,
            &[
                "update-ref",
                &format!("refs/sor/parked/main/{n}"),
                &git_side,
            ],
        );
    }
    import_now(&mut f);
    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
    super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
    assert_eq!(
        text(&git(&root, &["rev-parse", "refs/sor/parked/main/1"])),
        git_side
    );

    save_repo_side_preserving_branches(&mut f, 52);
    git(&root, &["update-ref", "refs/heads/main", &git_side]);
    for n in 1..=64 {
        git(
            &root,
            &["update-ref", "-d", &format!("refs/sor/parked/main/{n}")],
        );
    }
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
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    commit_empty(&f, "git side");
    save_repo_side(&mut f, 42);
    import_now(&mut f);
    let parked_revision = branch_revision(&f, b"parked:main:1");
    let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
    super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();

    git(&root, &["update-ref", "-d", "refs/sor/parked/main/1"]);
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
    super::super::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    save_repo_side(&mut f, 43);
    let detached = commit_tree(&f, &base, "detached git side");
    git(&root, &["checkout", "-q", "--detach", &detached]);

    import_now(&mut f);

    let parked_revision = branch_revision(&f, b"parked:HEAD:1");
    assert_eq!(mapped_git(&f, &parked_revision), detached);
}

#[test]
fn revision_reachability_follows_only_first_class_parents() {
    let f = fixture();
    let parent_change = Change {
        id: ChangeId([90; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: store(&f.repo, &Tree::empty()).unwrap(),
        description: b"parent".to_vec(),
        time: 0,
    };
    let parent = store(&f.repo, &parent_change).unwrap();
    let child = store(
        &f.repo,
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
        &f.repo,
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
    assert!(revision_reaches(&f.repo, &child, &parent).unwrap());
    assert!(!revision_reaches(&f.repo, &unrelated, &parent).unwrap());
    assert!(revision_reaches(&f.repo, &parent, &parent).unwrap());
}

fn parse_git_id(hex_str: &str) -> GitId {
    let bytes = hex::decode(hex_str.trim()).unwrap();
    GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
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
    assert!(matches!(
        attribute_probe_tree(
            &f.repo,
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            None,
            None,
            &mut cache,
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
    assert!(matches!(
        attribute_probe_tree(
            &f.repo,
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            None,
            None,
            &mut cache,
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
        flatten_tree(&f.repo, &ord_tree, b"", &mut flat_out),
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
fn attribute_probe_applies_unchanged_ancestor_gitattributes_to_modified_descendant() {
    let (mut f, _env) = start_repo("probe-ancestor-attrs");
    let root = root(&f);
    fs::create_dir_all(root.join("pkg/deep/nested")).unwrap();
    fs::write(root.join("pkg/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial");
    super::super::colocate::colocate(&f.repo).unwrap();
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
    super::super::colocate::colocate(&f.repo).unwrap();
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
    let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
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
    let probe = attribute_probe_tree(
        &f.repo,
        &mut reader,
        cfg.object_format,
        &c2_tree,
        Some(&c1_tree),
        Some(&empty_tree),
        &mut cache,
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
    let wc_tree = checkout_tree_for_move(
        &f.repo,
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
    let pruned = attribute_probe_tree(
        &f.repo,
        &mut reader,
        cfg.object_format,
        &c2_tree,
        Some(&c1_tree),
        Some(&c1_sor_tree),
        &mut cache,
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
        &mut reader,
        cfg.object_format,
        &c2_tree,
        None,
        None,
        &mut cache,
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
        &mut reader,
        cfg.object_format,
        &c2_tree,
        None,
        None,
        &mut cache,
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

    // Depth 200 fits at root (depth 0) and populates the cache.
    validate_git_tree_budget(
        &mut reader,
        ObjectFormat::Sha1,
        &deep_tree,
        b"",
        true,
        &mut cache,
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
        use rustix::fs::{mkfifoat, Mode, CWD};
        use std::os::unix::fs::symlink;

        // FIFO .git/config and symlink to /dev/null -> fall back to None without blocking.
        fs::remove_file(&cfg_path).unwrap();
        mkfifoat(CWD, &cfg_path, Mode::RUSR | Mode::WUSR).unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::remove_file(&cfg_path).unwrap();
        symlink("/dev/null", &cfg_path).unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::remove_file(&cfg_path).unwrap();
        fs::write(&cfg_path, &saved_cfg).unwrap();

        // FIFO .git/shallow and symlink to /dev/null -> fail closed without blocking.
        mkfifoat(CWD, &shallow_path, Mode::RUSR | Mode::WUSR).unwrap();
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
    }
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
    let probe = attribute_probe_tree(
        repo,
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(old_working_tree),
        &mut probe_cache,
    )
    .unwrap();
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg).unwrap();
    let mut conversion = Conversion {
        repo,
        git: git_bin,
        cfg,
        attrs: &attrs,
        reader,
        budget_cache: &mut budget_cache,
        inherited: &[],
        scratch: AttributeScratch::new(repo, cfg),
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
        let root: Tree = load(repo, tree_id).unwrap();
        let mut out = BTreeMap::new();
        crate::wc::tree::flatten(
            repo.store(),
            &root,
            &mut out,
            None,
            crate::wc::tree::EmptyDirs::Keep,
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
    crate::wc::tree::build_tree(repo.store(), &hybrid).unwrap()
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
    // - foreign_empty/sor~1/data (all-foreign empty dir)
    // - foreign_with_local/sor~1/data (all-foreign dir with local file below it)
    // - foreign_beats_local_file/sor~1/data (new foreign dir colliding with local file)
    // - smudge/.gitattributes + smudge/doc.txt (changed -> smudged to CRLF)
    let c2 = write_commit(
        &[
            ("100644", &b_same, "unchanged/a.txt"),
            ("100644", &b_same, "deleted_in_wc/keep.txt"),
            ("100644", &b_same, "del_only_dir/keep.txt"),
            ("100644", &b_v2, "file_to_dir/child.txt"),
            ("100644", &b_v2, "dir_to_file"),
            ("100644", &b_v2, "new_conflict_dir/added.txt"),
            ("100644", &b_foreign, "foreign_empty/sor~1/data"),
            ("100644", &b_foreign, "foreign_with_local/sor~1/data"),
            ("100644", &b_foreign, "foreign_beats_local_file/sor~1/data"),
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

    let old_working_tree = crate::wc::tree::build_tree(f.repo.store(), &wc_entries).unwrap();
    let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let mut probe_cache = HashMap::new();
    let mut budget_cache = TreeBudgetCache::new();

    let actual = checkout_tree_for_move(
        &f.repo,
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
    let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
    let fallback_blob = store_file(
        f.repo.store(),
        f.repo.config().hash,
        b"fallback\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let fallback_tree = store(
        &f.repo,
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
    let old_working_tree = crate::wc::tree::build_tree(f.repo.store(), &wc_entries).unwrap();

    let result = checkout_tree_for_move(
        &f.repo,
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
    let tree = crate::wc::tree::build_tree(f.repo.store(), &entries).unwrap();
    let wc_state_path = crate::wc::state::path(&f.repo);

    // 1. Missing wc-state file: zero flatten_tree calls and file is not created.
    let _ = take_flatten_tree_calls();
    filter_wc_state(&f.repo, &tree).unwrap();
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
    filter_wc_state(&f.repo, &tree).unwrap();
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
    filter_wc_state(&f.repo, &tree).unwrap();
    assert_eq!(take_flatten_tree_calls(), 1);
    assert_eq!(
        fs::metadata(&wc_state_path).unwrap().modified().unwrap(),
        old_time,
        "wc-state must not be rewritten when no special records are removed"
    );

    // 4. Stale Unmaterialized, Pending, and ConflictWritten records are pruned and saved.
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
        },
    );
    state.save(&f.repo).unwrap();

    let _ = take_flatten_tree_calls();
    filter_wc_state(&f.repo, &tree).unwrap();
    assert_eq!(take_flatten_tree_calls(), 1);
    let reloaded = WcState::load(&f.repo).unwrap();
    assert!(reloaded.records.contains_key(b"a.txt".as_slice()));
    assert!(reloaded.records.contains_key(b"link".as_slice()));
    assert!(!reloaded.records.contains_key(b"stale_unmat".as_slice()));
    assert!(!reloaded.records.contains_key(b"stale_pending".as_slice()));
    assert!(!reloaded.records.contains_key(b"stale_conflict".as_slice()));
}

fn fast_files_state(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Option<GitState> {
    match fast_files_state_with_mapping(repo, format, None) {
        FastFilesRead::State(state) => Some(state),
        FastFilesRead::Fallback { .. } | FastFilesRead::Skipped => None,
    }
}
