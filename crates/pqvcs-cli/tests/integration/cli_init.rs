//! CLI integration tests for `ord init` (Requirements 6.1 to 6.5, 18.1).

use std::fs;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord};
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;

use crate::common::Sor;
use crate::git_common::{git, init_git, isolate_git};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_no_init_leftovers(sor: &Sor) {
    let leftovers: Vec<_> = fs::read_dir(sor.work())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".sor-init-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn init_builds_the_layout_init_operation_and_first_snapshot() {
    let sor = Sor::new("init-basic");
    fs::write(sor.work().join("note.txt"), b"hello\n").unwrap();

    let out = sor.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "initialized ord repository\n");
    assert!(
        text(&out.stderr).contains("Created device key "),
        "{}",
        text(&out.stderr)
    );

    let config = fs::read_to_string(sor.work().join(".sor/config")).unwrap();
    for line in [
        "format = 1",
        "hash = sha384",
        "profile = default",
        "max_new_file_size = 1048576",
    ] {
        assert!(config.contains(line), "{config}");
    }
    assert!(config.contains("case_insensitive = "));
    let repository = config
        .lines()
        .find_map(|line| line.strip_prefix("repository = "))
        .unwrap();
    assert_eq!(repository.len(), 32);
    assert!(repository
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_no_init_leftovers(&sor);
    for path in [".sor/oplog", ".sor/lock", ".sor/wc-state"] {
        assert!(sor.work().join(path).is_file(), "{path}");
    }
    for path in [".sor/objects", ".sor/signers", ".sor/runs"] {
        assert!(sor.work().join(path).is_dir(), "{path}");
    }
    assert_eq!(
        fs::read_dir(sor.work().join(".sor/signers"))
            .unwrap()
            .count(),
        1
    );
    assert!(fs::read_dir(sor.key_dir()).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("device-key-")));

    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    assert_eq!(repo.config().repository.len(), 16);
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let types: Vec<u64> = idx.ops().iter().map(|op| op.op_type).collect();
    assert_eq!(types, vec![op_type::INIT, op_type::SNAPSHOT]);
    let init = idx.ops().first().unwrap();
    assert!(init.input_view.is_none());
    assert_eq!(init.created.len(), 1);
    let revision = init.created.first().unwrap();
    let change = Change::decode(&repo.store().get(revision).unwrap()).unwrap();
    assert!(change.parents.is_empty());
    assert!(change.predecessors.is_empty());
    assert!(change.description.is_empty());
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    assert!(
        tree.entries().is_empty(),
        "the init Operation names the empty Tree"
    );
}

#[test]
fn init_strict_sha512_writes_those_config_values() {
    let sor = Sor::new("init-strict-sha512");
    let out = sor.run(["init", "--no-git", "--strict", "--sha512"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let config = fs::read_to_string(sor.work().join(".sor/config")).unwrap();
    assert!(config.contains("hash = sha512"), "{config}");
    assert!(config.contains("profile = strict"), "{config}");

    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    assert_eq!(
        repo.config().hash,
        pqvcs_kernel::hash::HashAlgorithm::Sha512
    );
    assert_eq!(
        repo.config().profile,
        pqvcs_kernel::crypto::keys::Profile::Strict
    );
}

#[test]
fn init_in_an_existing_repository_refuses_and_changes_nothing() {
    let sor = Sor::new("init-twice");
    let first = sor.run(["init", "--no-git"]);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    let config_path = sor.work().join(".sor/config");
    let oplog_path = sor.work().join(".sor/oplog");
    let config_before = fs::read(&config_path).unwrap();
    let oplog_before = fs::read(&oplog_path).unwrap();
    let root_entries_before = fs::read_dir(sor.work()).unwrap().count();

    let out = sor.run(["init", "--no-git", "--strict", "--sha512"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("a repository already exists"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read(&config_path).unwrap(), config_before);
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
    assert_eq!(
        fs::read_dir(sor.work()).unwrap().count(),
        root_entries_before
    );
    assert_no_init_leftovers(&sor);
}

#[test]
fn a_key_failure_leaves_no_sor_or_temporary_directory() {
    let sor = Sor::new("init-key-failure");
    fs::remove_dir(sor.key_dir()).unwrap();
    fs::write(sor.key_dir(), b"not a directory").unwrap();

    let out = sor.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!sor.work().join(".sor").exists());
    assert_no_init_leftovers(&sor);
    assert_eq!(fs::read(sor.key_dir()).unwrap(), b"not a directory");
}

#[test]
fn init_refuses_a_sor_dir_that_is_not_a_repository() {
    let sor = Sor::new("init-existing-dir");
    fs::create_dir(sor.work().join(".sor")).unwrap();
    fs::write(sor.work().join(".sor/keep"), b"keep").unwrap();

    let out = sor.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("a repository already exists"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read(sor.work().join(".sor/keep")).unwrap(), b"keep");
    assert_eq!(
        fs::read_dir(sor.key_dir()).unwrap().count(),
        0,
        "no key is created when init refuses"
    );
    assert_no_init_leftovers(&sor);
}

#[test]
fn init_refuses_when_key_store_is_inside_working_copy() {
    let sor = Sor::new("init-keystore-inside-wc");
    let inside = sor.work().join(".keys");

    for key_dir in [inside.as_os_str(), std::ffi::OsStr::new(".keys")] {
        let out = sor
            .command_in(&sor.work(), ["init", "--no-git"])
            .env("PQVCS_KEY_DIR", key_dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = text(&out.stderr);
        assert!(stderr.contains("PQVCS_KEY_DIR"), "{stderr}");
        assert!(stderr.contains("inside working copy"), "{stderr}");
        assert!(!sor.work().join(".sor").exists());
        assert!(
            !inside.exists(),
            "no key directory created inside working copy"
        );
        assert_no_init_leftovers(&sor);
    }
}

#[test]
fn init_imports_existing_git_history_before_the_first_snapshot() {
    let sor = Sor::new("init-git-history-import");
    init_git(&sor, "false");
    fs::write(sor.work().join("tracked.txt"), b"tracked\n").unwrap();
    for args in [
        &["add", "tracked.txt"][..],
        &["commit", "--quiet", "-m", "git only"],
    ] {
        let out = git(&sor, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
    let tip = git(&sor, ["rev-parse", "HEAD"]);
    assert!(tip.status.success(), "{tip:?}");
    let tip = String::from_utf8_lossy(&tip.stdout).trim().to_owned();

    let mut command = sor.command(["init"]);
    isolate_git(&mut command, &sor);
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(sor.work().join(".sor").is_dir());
    assert!(sor.work().join(".sor/git/config").is_file());
    assert_no_init_leftovers(&sor);

    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let types: Vec<u64> = idx.ops().iter().map(|op| op.op_type).collect();
    let import_position = types
        .iter()
        .position(|op| *op == op_type::GIT_IMPORT)
        .unwrap_or_else(|| panic!("no git import operation in {types:?}"));
    let sync_id = idx.records()[import_position]
        .to_signed::<LocalOperationRecord>()
        .unwrap()
        .decode_record()
        .unwrap()
        .outputs
        .into_iter()
        .nth(1)
        .unwrap();
    let sync = GitSyncRecord::decode(&repo.store().get(&sync_id).unwrap()).unwrap();
    assert_eq!(sync.commits.len(), 1);
    let record = GitCommitRecord::decode(&repo.store().get(&sync.commits[0]).unwrap()).unwrap();
    assert_eq!(hex::encode(record.id.bytes()), tip);
    assert!(
        String::from_utf8_lossy(&record.body).contains("git only"),
        "{}",
        String::from_utf8_lossy(&record.body)
    );
}

#[test]
fn init_profile_and_hash_flags_match_strict_and_sha512_aliases() {
    let sor = Sor::new("init-profile-hash");
    let out = sor.run([
        "init",
        "--no-git",
        "--profile",
        "strict",
        "--hash",
        "sha512",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let config = fs::read_to_string(sor.work().join(".sor/config")).unwrap();
    assert!(config.contains("hash = sha512"), "{config}");
    assert!(config.contains("profile = strict"), "{config}");

    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    assert_eq!(
        repo.config().hash,
        pqvcs_kernel::hash::HashAlgorithm::Sha512
    );
    assert_eq!(
        repo.config().profile,
        pqvcs_kernel::crypto::keys::Profile::Strict
    );
}

#[test]
fn init_conflicting_profile_or_hash_flags_exit_two() {
    for args in [
        &["init", "--no-git", "--profile", "strict", "--strict"][..],
        &["init", "--no-git", "--profile", "default", "--strict"][..],
        &["init", "--no-git", "--hash", "sha512", "--sha512"][..],
        &["init", "--no-git", "--hash", "sha384", "--sha512"][..],
    ] {
        let sor = Sor::new("init-flag-conflict");
        let out = sor.run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, stderr: {}",
            text(&out.stderr)
        );
        assert!(!sor.work().join(".sor").exists(), "{args:?}");
    }
}

#[test]
fn ord_key_dir_takes_precedence_and_ignores_sign_key_dir() {
    let sor = Sor::new("init-ord-key-dir");
    let ord_dir = sor.dir().join("custom-ord-keys");
    let sign_dir = sor.dir().join("custom-sign-keys");

    let out = sor
        .command(["init", "--no-git"])
        .env("ORD_KEY_DIR", &ord_dir)
        .env("PQVCS_KEY_DIR", sor.key_dir())
        .env("ORD_SIGN_KEY_DIR", &sign_dir)
        .env("PQVCS_SIGN_KEY_DIR", &sign_dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    // Device key must be created under ORD_KEY_DIR, not PQVCS_KEY_DIR or *_SIGN_KEY_DIR.
    assert!(
        fs::read_dir(&ord_dir).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("device-key-")),
        "expected device key in ORD_KEY_DIR"
    );
    assert!(
        fs::read_dir(sor.key_dir()).unwrap().next().is_none(),
        "PQVCS_KEY_DIR must not be used when ORD_KEY_DIR is set"
    );
    assert!(
        !sign_dir.exists(),
        "ord must never read or create keys in ORD_SIGN_KEY_DIR / PQVCS_SIGN_KEY_DIR"
    );
}
