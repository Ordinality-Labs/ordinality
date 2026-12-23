//! CLI integration tests for `ord init` (Requirements 6.1 to 6.5, 18.1).

use std::fs;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord};
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;

use crate::common::git::{git, init_git, isolate_git};
use crate::common::{text, OrdHarness};

fn assert_no_init_leftovers(ord: &OrdHarness) {
    let leftovers: Vec<_> = fs::read_dir(ord.work())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".ord-init-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn init_builds_the_layout_init_operation_and_first_snapshot() {
    let ord = OrdHarness::new("init-basic");
    fs::write(ord.work().join("note.txt"), b"hello\n").unwrap();

    let out = ord.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out_text = text(&out.stdout);
    assert!(
        out_text.starts_with("initialized ord repository at "),
        "{out_text}"
    );
    assert!(
        out_text.contains("git colocation: off (skipped with --no-git)\n"),
        "{out_text}"
    );
    assert!(
        out_text.contains("signing profile: default\n"),
        "{out_text}"
    );
    assert!(out_text.contains("device key: "), "{out_text}");
    assert!(out_text.contains("tracked files: 1\n"), "{out_text}");
    assert!(
        out_text.contains("next: ord status, ord save -m \"<message>\", ord verify\n"),
        "{out_text}"
    );
    assert!(
        text(&out.stderr).contains("Created device key "),
        "{}",
        text(&out.stderr)
    );

    let config = fs::read_to_string(ord.work().join(".ord/config")).unwrap();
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
    assert_no_init_leftovers(&ord);
    for path in [".ord/oplog", ".ord/lock", ".ord/wc-state"] {
        assert!(ord.work().join(path).is_file(), "{path}");
    }
    for path in [".ord/objects", ".ord/signers", ".ord/runs"] {
        assert!(ord.work().join(path).is_dir(), "{path}");
    }
    assert_eq!(
        fs::read_dir(ord.work().join(".ord/signers"))
            .unwrap()
            .count(),
        1
    );
    assert!(fs::read_dir(ord.key_dir()).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("device-key-")));

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert_eq!(repo.config().repository.len(), 16);
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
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
    let ord = OrdHarness::new("init-strict-sha512");
    let out = ord.run(["init", "--no-git", "--strict", "--sha512"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out_text = text(&out.stdout);
    assert!(out_text.contains("signing profile: strict\n"), "{out_text}");
    assert!(out_text.contains("tracked files: 0\n"), "{out_text}");
    let config = fs::read_to_string(ord.work().join(".ord/config")).unwrap();
    assert!(config.contains("hash = sha512"), "{config}");
    assert!(config.contains("profile = strict"), "{config}");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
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
    let ord = OrdHarness::new("init-twice");
    let first = ord.run(["init", "--no-git"]);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    let config_path = ord.work().join(".ord/config");
    let oplog_path = ord.work().join(".ord/oplog");
    let config_before = fs::read(&config_path).unwrap();
    let oplog_before = fs::read(&oplog_path).unwrap();
    let root_entries_before = fs::read_dir(ord.work()).unwrap().count();

    let out = ord.run(["init", "--no-git", "--strict", "--sha512"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("a repository already exists"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read(&config_path).unwrap(), config_before);
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
    assert_eq!(
        fs::read_dir(ord.work()).unwrap().count(),
        root_entries_before
    );
    assert_no_init_leftovers(&ord);
}

#[test]
fn a_key_failure_leaves_no_sor_or_temporary_directory() {
    let ord = OrdHarness::new("init-key-failure");
    fs::remove_dir(ord.key_dir()).unwrap();
    fs::write(ord.key_dir(), b"not a directory").unwrap();

    let out = ord.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!ord.work().join(".ord").exists());
    assert_no_init_leftovers(&ord);
    assert_eq!(fs::read(ord.key_dir()).unwrap(), b"not a directory");
}

#[test]
fn init_refuses_a_sor_dir_that_is_not_a_repository() {
    let ord = OrdHarness::new("init-existing-dir");
    fs::create_dir(ord.work().join(".ord")).unwrap();
    fs::write(ord.work().join(".ord/keep"), b"keep").unwrap();

    let out = ord.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("a repository already exists"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(fs::read(ord.work().join(".ord/keep")).unwrap(), b"keep");
    assert_eq!(
        fs::read_dir(ord.key_dir()).unwrap().count(),
        0,
        "no key is created when init refuses"
    );
    assert_no_init_leftovers(&ord);
}

#[test]
fn init_refuses_when_key_store_is_inside_working_copy() {
    let ord = OrdHarness::new("init-keystore-inside-wc");
    let inside = ord.work().join(".keys");

    for key_dir in [inside.as_os_str(), std::ffi::OsStr::new(".keys")] {
        let out = ord
            .command_in(&ord.work(), ["init", "--no-git"])
            .env("PQVCS_KEY_DIR", key_dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = text(&out.stderr);
        assert!(stderr.contains("PQVCS_KEY_DIR"), "{stderr}");
        assert!(stderr.contains("inside working copy"), "{stderr}");
        assert!(!ord.work().join(".ord").exists());
        assert!(
            !inside.exists(),
            "no key directory created inside working copy"
        );
        assert_no_init_leftovers(&ord);
    }
}

#[test]
fn init_imports_existing_git_history_before_the_first_snapshot() {
    let ord = OrdHarness::new("init-git-history-import");
    init_git(&ord, "false");
    fs::write(ord.work().join("tracked.txt"), b"tracked\n").unwrap();
    for args in [
        &["add", "tracked.txt"][..],
        &["commit", "--quiet", "-m", "git only"],
    ] {
        let out = git(&ord, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }
    let tip = git(&ord, ["rev-parse", "HEAD"]);
    assert!(tip.status.success(), "{tip:?}");
    let tip = String::from_utf8_lossy(&tip.stdout).trim().to_owned();

    let mut command = ord.command(["init"]);
    isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out_text = text(&out.stdout);
    assert!(
        out_text.starts_with("initialized ord repository at "),
        "{out_text}"
    );
    assert!(out_text.contains("git colocation: active\n"), "{out_text}");
    assert!(out_text.contains("tracked files: 1\n"), "{out_text}");
    assert!(
        out_text.contains("next: ord status, ord save -m \"<message>\", ord verify\n"),
        "{out_text}"
    );
    assert!(ord.work().join(".ord").is_dir());
    assert!(ord.work().join(".ord/git/config").is_file());
    assert_no_init_leftovers(&ord);

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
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
fn init_colocated_reports_active_status_and_next_steps() {
    let ord = OrdHarness::new("init-colocated-stdout");
    let mut command = ord.command(["init"]);
    isolate_git(&mut command, &ord);
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out_text = text(&out.stdout);
    assert!(
        out_text.starts_with("initialized ord repository at "),
        "{out_text}"
    );
    assert!(out_text.contains("git colocation: active\n"), "{out_text}");
    assert!(
        out_text.contains("signing profile: default\n"),
        "{out_text}"
    );
    assert!(out_text.contains("device key: "), "{out_text}");
    assert!(out_text.contains("tracked files: 0\n"), "{out_text}");
    assert!(
        out_text.contains("next: ord status, ord save -m \"<message>\", ord verify\n"),
        "{out_text}"
    );
    assert!(ord.work().join(".ord/git/config").is_file());
}

#[test]
fn init_reports_exact_key_path_and_neutral_guidance_for_damaged_mismatched_and_symlinked_key() {
    use pqvcs_cli::display::escape;
    use pqvcs_kernel::crypto::{KeyPair, Profile};

    // 1. Corrupted device-key-default.
    let ord = OrdHarness::new("init-damaged-device-key");
    let key_path = ord.key_dir().join("device-key-default");
    fs::write(&key_path, b"corrupted-secret-payload-do-not-echo\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = ord.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    let escaped_path = escape(key_path.as_os_str().as_encoded_bytes());
    assert!(
        stderr.contains(&escaped_path),
        "expected path {escaped_path} in stderr: {stderr}"
    );
    assert!(stderr.contains("damaged or incomplete"), "{stderr}");
    assert!(!stderr.contains("release"), "{stderr}");
    assert!(!stderr.contains("corrupted-secret-payload"), "{stderr}");

    // 2. Algorithm-mismatched device-key-default (strict ML-DSA-87 key in default slot).
    let ord_mismatch = OrdHarness::new("init-mismatched-device-key");
    let mismatch_path = ord_mismatch.key_dir().join("device-key-default");
    let (_pair, strict_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let strict_text = strict_secret.to_text().unwrap();
    fs::write(&mismatch_path, format!("{}\n", strict_text.as_str())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mismatch_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out_mismatch = ord_mismatch.run(["init", "--no-git"]);
    assert_eq!(out_mismatch.status.code(), Some(1));
    let stderr_mismatch = text(&out_mismatch.stderr);
    let escaped_mismatch = escape(mismatch_path.as_os_str().as_encoded_bytes());
    assert!(
        stderr_mismatch.contains(&escaped_mismatch),
        "expected path {escaped_mismatch} in stderr: {stderr_mismatch}"
    );
    assert!(
        stderr_mismatch.contains("damaged or incomplete"),
        "{stderr_mismatch}"
    );
    assert!(!stderr_mismatch.contains("release"), "{stderr_mismatch}");
    assert!(
        !stderr_mismatch.contains("pqvcs-secret-key-v1"),
        "{stderr_mismatch}"
    );

    // 3. Symlinked device-key-default (Unix).
    #[cfg(unix)]
    {
        let ord_link = OrdHarness::new("init-symlinked-device-key");
        let target_path = ord_link.key_dir().join("other-file");
        fs::write(&target_path, b"target\n").unwrap();
        let link_path = ord_link.key_dir().join("device-key-default");
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
        let out_link = ord_link.run(["init", "--no-git"]);
        assert_eq!(out_link.status.code(), Some(1));
        let stderr_link = text(&out_link.stderr);
        let escaped_link = escape(link_path.as_os_str().as_encoded_bytes());
        assert!(
            stderr_link.contains(&escaped_link),
            "expected path {escaped_link} in stderr: {stderr_link}"
        );
        assert!(!stderr_link.contains("release"), "{stderr_link}");
    }
}
