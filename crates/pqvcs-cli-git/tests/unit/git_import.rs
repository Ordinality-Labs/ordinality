use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::import::import;
use std::collections::BTreeSet;

use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use std::fs;

fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
    let out = real_git(root, args);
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
