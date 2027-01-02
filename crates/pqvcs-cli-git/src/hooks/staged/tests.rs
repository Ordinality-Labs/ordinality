use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;

use super::{build_via_git, try_build_in_process, StagedEntryUpdate, SyntheticGitIndex};
use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
use crate::git::binary::Git;
use crate::git::config::{find_and_read, FoundGitConfig, GitConfig};
use crate::git::index::lock::TempIndex;

fn run_git_ok(root: &Path, args: &[&str]) -> String {
    let out = real_git(root, args);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn diff_cached_raw(git: &Git, index_path: &Path) -> Vec<u8> {
    git.run_in(
        git.work_tree(),
        index_path,
        &[
            OsStr::new("diff"),
            OsStr::new("--cached"),
            OsStr::new("--raw"),
            OsStr::new("--no-renames"),
            OsStr::new("-z"),
        ],
        b"",
    )
    .expect("git diff --cached --raw")
}

fn assert_in_process_matches_git(
    git: &Git,
    cfg: &GitConfig,
    updates: &[StagedEntryUpdate],
    context: &str,
) {
    let in_proc_temp = TempIndex::new(git.git_dir());
    let built = try_build_in_process(git, cfg, cfg.object_format, updates, &in_proc_temp.path)
        .expect("try_build_in_process");
    assert!(
        built,
        "expected in-process synthesis to succeed for {context}"
    );

    let git_temp = TempIndex::new(git.git_dir());
    build_via_git(git, cfg.object_format, updates, &git_temp.path).expect("build_via_git");

    let in_proc_diff = diff_cached_raw(git, &in_proc_temp.path);
    let git_diff = diff_cached_raw(git, &git_temp.path);
    assert_eq!(
        in_proc_diff, git_diff,
        "diff --cached --raw mismatch for {context}"
    );
}

fn run_differential_suite_for_format(format: ObjectFormat) {
    let fmt_name = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };
    let dir = TestDir::new(&format!("synth-diff-{fmt_name}"));
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let init_out = real_git(
        &root,
        &["init", "-b", "main", &format!("--object-format={fmt_name}")],
    );
    assert!(
        init_out.status.success(),
        "git init --object-format={fmt_name} failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    run_git_ok(&root, &["config", "user.name", "Test"]);
    run_git_ok(&root, &["config", "user.email", "test@example.com"]);

    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (git, cfg) = match find_and_read(&repo).unwrap() {
        FoundGitConfig::Ready(g, c) => (g, *c),
        FoundGitConfig::Unavailable(u) => panic!("git unavailable: {u:?}"),
    };
    assert_eq!(cfg.object_format, format);

    let dummy_sub_id = GitId::new(format, &vec![0xab; format.digest_len()]).unwrap();

    // 1. Unborn HEAD with regular file, executable, symlink, and submodule.
    let unborn_updates = vec![
        StagedEntryUpdate::Blob {
            path: b"new.txt".to_vec(),
            mode: 0o100644,
            content: b"hello unborn\n".to_vec(),
        },
        StagedEntryUpdate::Blob {
            path: b"bin/run.sh".to_vec(),
            mode: 0o100755,
            content: b"#!/bin/sh\nexit 0\n".to_vec(),
        },
        StagedEntryUpdate::Blob {
            path: b"link.txt".to_vec(),
            mode: 0o120000,
            content: b"new.txt".to_vec(),
        },
        StagedEntryUpdate::GitLink {
            path: b"submod".to_vec(),
            id: dummy_sub_id.clone(),
        },
    ];
    assert_in_process_matches_git(&git, &cfg, &unborn_updates, &format!("{fmt_name}/unborn"));

    // 2. Create base commit containing files, executable, symlink, nested dir, and file-to-dir target.
    fs::write(root.join("keep.txt"), b"keep v1\n").unwrap();
    fs::write(root.join("modify.txt"), b"mod v1\n").unwrap();
    fs::write(root.join("delete.txt"), b"bye\n").unwrap();
    fs::write(root.join("chmod.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(root.join("file_to_dir"), b"was a file\n").unwrap();
    fs::create_dir_all(root.join("dir_to_file").join("nested")).unwrap();
    fs::write(root.join("dir_to_file").join("a.txt"), b"a\n").unwrap();
    fs::write(
        root.join("dir_to_file").join("nested").join("b.txt"),
        b"b\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("keep.txt", root.join("old_link")).unwrap();
    run_git_ok(&root, &["add", "."]);
    run_git_ok(&root, &["commit", "-q", "-m", "base"]);

    let (git, cfg) = match find_and_read(&repo).unwrap() {
        FoundGitConfig::Ready(g, c) => (g, *c),
        FoundGitConfig::Unavailable(u) => panic!("git unavailable: {u:?}"),
    };

    let updates = vec![
        StagedEntryUpdate::Blob {
            path: b"added/file.txt".to_vec(),
            mode: 0o100644,
            content: b"brand new\n".to_vec(),
        },
        StagedEntryUpdate::Blob {
            path: b"modify.txt".to_vec(),
            mode: 0o100644,
            content: b"mod v2\n".to_vec(),
        },
        StagedEntryUpdate::Delete {
            path: b"delete.txt".to_vec(),
        },
        StagedEntryUpdate::Blob {
            path: b"chmod.sh".to_vec(),
            mode: 0o100755,
            content: b"#!/bin/sh\necho hi\n".to_vec(),
        },
        StagedEntryUpdate::Blob {
            path: b"old_link".to_vec(),
            mode: 0o120000,
            content: b"modify.txt".to_vec(),
        },
        StagedEntryUpdate::GitLink {
            path: b"vendor/sub".to_vec(),
            id: dummy_sub_id,
        },
        StagedEntryUpdate::Blob {
            path: b"file_to_dir/child.txt".to_vec(),
            mode: 0o100644,
            content: b"now a dir\n".to_vec(),
        },
        StagedEntryUpdate::Blob {
            path: b"dir_to_file".to_vec(),
            mode: 0o100644,
            content: b"now a file\n".to_vec(),
        },
    ];
    assert_in_process_matches_git(&git, &cfg, &updates, &format!("{fmt_name}/full-diff"));

    // 3. Packed-refs HEAD resolution test.
    run_git_ok(&root, &["pack-refs", "--all"]);
    assert_in_process_matches_git(&git, &cfg, &updates, &format!("{fmt_name}/packed-refs"));

    // 4. Detached HEAD resolution test.
    let head_oid = run_git_ok(&root, &["rev-parse", "HEAD"]);
    run_git_ok(&root, &["checkout", "--detach", "-q", head_oid.trim()]);
    assert_in_process_matches_git(&git, &cfg, &updates, &format!("{fmt_name}/detached-head"));
}

#[test]
fn differential_in_process_matches_git_sha1_and_sha256() {
    run_differential_suite_for_format(ObjectFormat::Sha1);
    run_differential_suite_for_format(ObjectFormat::Sha256);
}

#[test]
fn unborn_head_in_process_succeeds_with_case_and_unicode_folding() {
    let dir = TestDir::new("synth-unborn-folding");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    run_git_ok(&root, &["init", "-b", "main"]);
    run_git_ok(&root, &["config", "core.ignorecase", "true"]);
    run_git_ok(&root, &["config", "core.precomposeunicode", "true"]);

    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (git, cfg) = match find_and_read(&repo).unwrap() {
        FoundGitConfig::Ready(g, c) => (g, *c),
        FoundGitConfig::Unavailable(u) => panic!("git unavailable: {u:?}"),
    };
    assert!(cfg.ignorecase, "expected core.ignorecase=true");

    let updates = vec![StagedEntryUpdate::Blob {
        path: b"new.txt".to_vec(),
        mode: 0o100644,
        content: b"hello folding unborn\n".to_vec(),
    }];
    assert_in_process_matches_git(&git, &cfg, &updates, "folding/unborn-no-packed-refs");

    // Also verify when packed-refs exists but does not contain HEAD's unborn branch.
    fs::write(
        git.common_dir().join("packed-refs"),
        b"# pack-refs with: peeled fully-peeled sorted \n",
    )
    .unwrap();
    assert_in_process_matches_git(&git, &cfg, &updates, "folding/unborn-with-packed-refs");
}

#[test]
fn replacement_refs_fall_back_to_git_with_identical_diff() {
    let dir = TestDir::new("synth-fallback-replace");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    run_git_ok(&root, &["init", "-b", "main"]);
    run_git_ok(&root, &["config", "user.name", "Test"]);
    run_git_ok(&root, &["config", "user.email", "test@example.com"]);

    fs::write(root.join("a.txt"), b"original\n").unwrap();
    run_git_ok(&root, &["add", "a.txt"]);
    run_git_ok(&root, &["commit", "-q", "-m", "first"]);
    let first = run_git_ok(&root, &["rev-parse", "HEAD"]).trim().to_owned();

    fs::write(root.join("b.txt"), b"second\n").unwrap();
    run_git_ok(&root, &["add", "b.txt"]);
    run_git_ok(&root, &["commit", "-q", "-m", "second"]);
    let second = run_git_ok(&root, &["rev-parse", "HEAD"]).trim().to_owned();

    run_git_ok(&root, &["replace", &second, &first]);

    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (git, cfg) = match find_and_read(&repo).unwrap() {
        FoundGitConfig::Ready(g, c) => (g, *c),
        FoundGitConfig::Unavailable(u) => panic!("git unavailable: {u:?}"),
    };

    let updates = vec![StagedEntryUpdate::Blob {
        path: b"c.txt".to_vec(),
        mode: 0o100644,
        content: b"added\n".to_vec(),
    }];

    let probe_temp = TempIndex::new(git.git_dir());
    assert!(
        !try_build_in_process(&git, &cfg, cfg.object_format, &updates, &probe_temp.path).unwrap(),
        "active replacement refs must trigger Git fallback"
    );

    let built =
        SyntheticGitIndex::build_with_resolver(&root, &updates, "pre-save", "test", None).unwrap();
    let git_temp = TempIndex::new(git.git_dir());
    build_via_git(&git, cfg.object_format, &updates, &git_temp.path).unwrap();
    assert_eq!(
        diff_cached_raw(&git, &built.temp.path),
        diff_cached_raw(&git, &git_temp.path)
    );
}

#[test]
fn reftable_repo_falls_back_to_git_with_identical_diff() {
    let dir = TestDir::new("synth-fallback-reftable");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let init_out = real_git(&root, &["init", "-b", "main", "--ref-format=reftable"]);
    if !init_out.status.success() {
        return;
    }
    run_git_ok(&root, &["config", "user.name", "Test"]);
    run_git_ok(&root, &["config", "user.email", "test@example.com"]);
    fs::write(root.join("a.txt"), b"hello reftable\n").unwrap();
    run_git_ok(&root, &["add", "a.txt"]);
    run_git_ok(&root, &["commit", "-q", "-m", "init"]);

    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (git, cfg) = match find_and_read(&repo).unwrap() {
        FoundGitConfig::Ready(g, c) => (g, *c),
        FoundGitConfig::Unavailable(u) => panic!("git unavailable: {u:?}"),
    };

    let updates = vec![StagedEntryUpdate::Blob {
        path: b"b.txt".to_vec(),
        mode: 0o100644,
        content: b"added\n".to_vec(),
    }];

    let probe_temp = TempIndex::new(git.git_dir());
    assert!(
        !try_build_in_process(&git, &cfg, cfg.object_format, &updates, &probe_temp.path).unwrap(),
        "RefStorage::Reftable must trigger Git fallback"
    );

    let built =
        SyntheticGitIndex::build_with_resolver(&root, &updates, "pre-save", "test", None).unwrap();
    let git_temp = TempIndex::new(git.git_dir());
    build_via_git(&git, cfg.object_format, &updates, &git_temp.path).unwrap();
    assert_eq!(
        diff_cached_raw(&git, &built.temp.path),
        diff_cached_raw(&git, &git_temp.path)
    );
}
