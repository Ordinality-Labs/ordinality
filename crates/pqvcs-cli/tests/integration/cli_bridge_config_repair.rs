//! Integration tests for `.ord/git/config` corruption diagnostics and
//! deterministic reconstruction in `ord doctor --fix` and `ord verify --repair`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_test_support::git::{git, git_text, init_git, ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn setup_colocated_sha1(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    init_git(&ord, "false");
    ok_ord_in_process(&ord, &["init"]);
    fs::write(ord.work().join("hello.txt"), b"hello world\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial commit"]);
    ord
}

fn setup_colocated_sha256(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    let init = git(&ord, ["init", "-q", "-b", "main", "--object-format=sha256"]);
    assert!(
        init.status.success(),
        "git init --object-format=sha256 failed: {init:?}"
    );
    git_text(&ord, &["config", "user.name", "Test User"]);
    git_text(&ord, &["config", "user.email", "test@example.com"]);
    git_text(&ord, &["config", "core.autocrlf", "false"]);
    ok_ord_in_process(&ord, &["init"]);
    fs::write(ord.work().join("hello.txt"), b"hello sha256\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial sha256"]);
    ord
}

#[allow(clippy::disallowed_methods)]
fn move_git_away(ord: &OrdHarness) {
    fs::rename(ord.work().join(".git"), ord.dir().join("git-away")).unwrap();
}

#[test]
fn doctor_and_doctor_fix_reconstruct_corrupt_sha1_bridge_config() {
    let ord = setup_colocated_sha1("bridge-cfg-doctor-sha1");
    let ord_dir = ord.work().join(".ord");
    let config_path = ord_dir.join("git").join("config");
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );

    // Corrupt `.ord/git/config` with malformed/truncated content.
    fs::write(&config_path, b"format = 1\nobject_format = ").unwrap();
    let before = snapshot_tree(&ord_dir);

    // 1. Read-only `ord doctor` exits 1, attributes failure to `git`, no `working_copy_cache` error, never mutates `.ord/`.
    let doc = run_ord_in_process(&ord, &["doctor"]);
    assert_eq!(doc.status.code(), Some(1), "{doc:?}");
    assert!(doc.stderr.is_empty(), "stderr: {}", stderr(&doc));
    let doc_out = stdout(&doc);
    assert!(doc_out.contains("[error] git:"), "{doc_out}");
    assert!(doc_out.contains("malformed .ord/git/config"), "{doc_out}");
    assert!(doc_out.contains("ord doctor --fix"), "{doc_out}");
    assert!(
        !doc_out.contains("working_copy_cache"),
        "unexpected working_copy_cache error: {doc_out}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    let doc_json = run_ord_in_process(&ord, &["doctor", "--json"]);
    assert_eq!(doc_json.status.code(), Some(1), "{doc_json:?}");
    let doc_json_out = stdout(&doc_json);
    assert!(
        doc_json_out.contains("\"name\":\"git\",\"status\":\"error\""),
        "{doc_json_out}"
    );
    assert!(
        !doc_json_out.contains("working_copy_cache"),
        "{doc_json_out}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor --json must not mutate .ord"
    );

    // 2. `ord doctor --fix --dry-run` plans reconstruction in human and JSON without modifying `.ord/`.
    let dry = run_ord_in_process(&ord, &["doctor", "--fix", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(1), "{dry:?}");
    let dry_out = stdout(&dry);
    assert!(dry_out.contains("[plan] .ord/git/config:"), "{dry_out}");
    assert!(dry_out.contains("object_format = sha1"), "{dry_out}");
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor --fix --dry-run must not mutate .ord"
    );

    let dry_json = run_ord_in_process(&ord, &["doctor", "--fix", "--dry-run", "--json"]);
    assert_eq!(dry_json.status.code(), Some(1), "{dry_json:?}");
    let dry_json_out = stdout(&dry_json);
    assert!(
        dry_json_out.contains("\"kind\":\"reconstruct_bridge_config\""),
        "{dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"id\":\".ord/git/config\""),
        "{dry_json_out}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor --fix --dry-run --json must not mutate .ord"
    );

    // 3. `ord doctor --fix --yes` backs up damaged file, rewrites valid config, passes post-repair scan.
    let fixed = ok_ord_in_process(&ord, &["doctor", "--fix", "--yes"]);
    let fixed_out = stdout(&fixed);
    assert!(
        fixed_out.contains("[repaired] .ord/git/config:"),
        "{fixed_out}"
    );
    assert!(fixed_out.contains("[ok] git:"), "{fixed_out}");
    assert!(fixed_out.contains("colocation active"), "{fixed_out}");
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );

    // Backup of damaged file was created in `.ord/backups/`.
    let backups_dir = ord_dir.join("backups");
    assert!(backups_dir.is_dir(), "expected .ord/backups/ to exist");
    let has_backup = fs::read_dir(&backups_dir).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("bridge-config-")
    });
    assert!(has_backup, "expected bridge-config backup in .ord/backups/");

    // 4. `ord status` and `ord verify` pass immediately.
    ok_ord_in_process(&ord, &["status"]);
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn verify_and_verify_repair_reconstruct_corrupt_sha1_bridge_config() {
    let ord = setup_colocated_sha1("bridge-cfg-verify-sha1");
    let ord_dir = ord.work().join(".ord");
    let config_path = ord_dir.join("git").join("config");

    // Oversized corrupt `.ord/git/config` (> MAX_BRIDGE_CONFIG_BYTES).
    fs::write(&config_path, vec![b'x'; 2048]).unwrap();
    let before = snapshot_tree(&ord_dir);

    // 1. Read-only `ord verify` exits 1 and directs users to `ord verify --repair --dry-run`.
    let ver = run_ord_in_process(&ord, &["verify"]);
    assert_eq!(ver.status.code(), Some(1), "{ver:?}");
    let ver_err = stderr(&ver);
    assert!(ver_err.contains("bridge config is invalid"), "{ver_err}");
    assert!(
        ver_err.contains("ord verify --repair --dry-run"),
        "{ver_err}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "verify must not mutate .ord"
    );

    // 2. `ord verify --repair --dry-run` reports repairable local metadata instead of VerifyUnrepairable.
    let dry = ok_ord_in_process(&ord, &["verify", "--repair", "--dry-run"]);
    let dry_out = stdout(&dry);
    assert!(dry_out.contains(".ord/git/config"), "{dry_out}");
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "verify --repair --dry-run must not mutate .ord"
    );

    let dry_json = ok_ord_in_process(&ord, &["verify", "--repair", "--dry-run", "--json"]);
    let dry_json_out = stdout(&dry_json);
    assert!(
        dry_json_out.contains("\"status\":\"repairable_local_metadata\""),
        "{dry_json_out}"
    );
    assert!(dry_json_out.contains(".ord/git/config"), "{dry_json_out}");
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "verify --repair --dry-run --json must not mutate .ord"
    );

    // 3. `ord verify --repair --yes` backs up `.ord` into `.ord/backups/`, rewrites config, exits 0.
    let repaired = ok_ord_in_process(&ord, &["verify", "--repair", "--yes"]);
    let repaired_out = stdout(&repaired);
    assert!(repaired_out.contains("backed up .ord to"), "{repaired_out}");
    assert!(
        repaired_out.contains("reconstructed .ord/git/config (object_format = sha1)"),
        "{repaired_out}"
    );
    assert!(repaired_out.contains("verified "), "{repaired_out}");
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );

    // 4. `ord status` and `ord verify` exit 0 immediately.
    ok_ord_in_process(&ord, &["status"]);
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn doctor_fix_and_verify_repair_reconstruct_sha256_bridge_config() {
    // Test doctor --fix --yes on SHA-256 repo.
    let ord1 = setup_colocated_sha256("bridge-cfg-doctor-sha256");
    let cfg1 = ord1.work().join(".ord").join("git").join("config");
    assert_eq!(
        fs::read_to_string(&cfg1).unwrap(),
        "format = 1\nobject_format = sha256\n"
    );
    fs::write(&cfg1, b"corrupt\n").unwrap();
    ok_ord_in_process(&ord1, &["doctor", "--fix", "--yes"]);
    assert_eq!(
        fs::read_to_string(&cfg1).unwrap(),
        "format = 1\nobject_format = sha256\n"
    );
    ok_ord_in_process(&ord1, &["status"]);
    ok_ord_in_process(&ord1, &["verify"]);

    // Test verify --repair --yes on SHA-256 repo.
    let ord2 = setup_colocated_sha256("bridge-cfg-verify-sha256");
    let cfg2 = ord2.work().join(".ord").join("git").join("config");
    fs::write(&cfg2, b"").unwrap();
    ok_ord_in_process(&ord2, &["verify", "--repair", "--yes"]);
    assert_eq!(
        fs::read_to_string(&cfg2).unwrap(),
        "format = 1\nobject_format = sha256\n"
    );
    ok_ord_in_process(&ord2, &["status"]);
    ok_ord_in_process(&ord2, &["verify"]);
}

#[test]
fn pre_first_sync_reconstruction_uses_git_config() {
    // Colocated repo before any git_sync record exists (init on empty .git, no save).
    let ord1 = OrdHarness::shared("bridge-cfg-pre-sync-doctor");
    init_git(&ord1, "false");
    ok_ord_in_process(&ord1, &["init"]);
    let cfg1 = ord1.work().join(".ord").join("git").join("config");
    fs::write(&cfg1, b"truncated").unwrap();

    let fixed = ok_ord_in_process(&ord1, &["doctor", "--fix", "--yes"]);
    assert!(
        stdout(&fixed).contains(".git configuration"),
        "{}",
        stdout(&fixed)
    );
    assert_eq!(
        fs::read_to_string(&cfg1).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );
    ok_ord_in_process(&ord1, &["status"]);
    ok_ord_in_process(&ord1, &["verify"]);

    let ord2 = OrdHarness::shared("bridge-cfg-pre-sync-verify");
    init_git(&ord2, "false");
    ok_ord_in_process(&ord2, &["init"]);
    let cfg2 = ord2.work().join(".ord").join("git").join("config");
    fs::write(&cfg2, b"truncated").unwrap();

    ok_ord_in_process(&ord2, &["verify", "--repair", "--yes"]);
    assert_eq!(
        fs::read_to_string(&cfg2).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );
    ok_ord_in_process(&ord2, &["status"]);
    ok_ord_in_process(&ord2, &["verify"]);
}

#[test]
fn git_unavailable_oplog_only_reconstruction_uses_signed_git_sync() {
    // 1. Git binary unavailable (empty PATH) + no warm config-cache: `ord doctor --fix --yes`
    //    reconstructs `.ord/git/config` from signed `git_sync` records and exits 0.
    let ord1 = setup_colocated_sha1("bridge-cfg-oplog-only-doctor");
    let cfg1 = ord1.work().join(".ord").join("git").join("config");
    let _ = fs::remove_file(ord1.work().join(".ord").join("git").join("config-cache"));
    fs::write(&cfg1, b"bad").unwrap();

    let fixed = ord1.run_in_process_with_env(
        &ord1.work(),
        ["doctor", "--fix", "--yes"],
        &[("PATH", Some(std::ffi::OsStr::new("")))],
    );
    assert_eq!(fixed.status.code(), Some(0), "{fixed:?}");
    assert!(
        stdout(&fixed).contains("signed git_sync records"),
        "{}",
        stdout(&fixed)
    );
    assert_eq!(
        fs::read_to_string(&cfg1).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );
    ok_ord_in_process(&ord1, &["status"]);
    ok_ord_in_process(&ord1, &["verify"]);

    // 2. `.git` moved away (offline): `ord verify --repair --yes` reconstructs
    //    `.ord/git/config` from signed `git_sync` records and exits 0.
    let ord2 = setup_colocated_sha1("bridge-cfg-oplog-only-verify");
    move_git_away(&ord2);
    let cfg2 = ord2.work().join(".ord").join("git").join("config");
    let _ = fs::remove_file(ord2.work().join(".ord").join("git").join("config-cache"));
    fs::write(&cfg2, b"bad").unwrap();

    ok_ord_in_process(&ord2, &["verify", "--repair", "--yes"]);
    assert_eq!(
        fs::read_to_string(&cfg2).unwrap(),
        "format = 1\nobject_format = sha1\n"
    );
    ok_ord_in_process(&ord2, &["verify"]);
}

#[test]
fn format_mismatch_refuses_reconstruction_and_preserves_ord() {
    let ord = setup_colocated_sha1("bridge-cfg-format-mismatch");
    let ord_dir = ord.work().join(".ord");
    let config_path = ord_dir.join("git").join("config");

    // Replace `.git` with a SHA-256 repository while signed `git_sync` records are SHA-1.
    fs::remove_dir_all(ord.work().join(".git")).unwrap();
    let init = git(&ord, ["init", "-q", "-b", "main", "--object-format=sha256"]);
    assert!(init.status.success(), "{init:?}");
    git_text(&ord, &["config", "user.name", "Test User"]);
    git_text(&ord, &["config", "user.email", "test@example.com"]);
    // Remove warm config-cache if present so `.git` is probed directly.
    let _ = fs::remove_file(ord_dir.join("git").join("config-cache"));

    fs::write(&config_path, b"corrupt").unwrap();
    let before = snapshot_tree(&ord_dir);

    // 1. `ord doctor --fix --yes` refuses and leaves `.ord/` untouched.
    let doc_fix = run_ord_in_process(&ord, &["doctor", "--fix", "--yes"]);
    assert_eq!(doc_fix.status.code(), Some(1), "{doc_fix:?}");
    let doc_out = stdout(&doc_fix);
    assert!(doc_out.contains("object_format mismatch"), "{doc_out}");
    assert!(
        !doc_out.contains("working_copy_cache"),
        "unexpected working_copy_cache error: {doc_out}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor --fix must not modify .ord on format mismatch"
    );

    // 2. `ord verify --repair --dry-run` and `--yes` refuse and leave `.ord/` untouched.
    for args in [
        &["verify", "--repair", "--dry-run"][..],
        &["verify", "--repair", "--yes"][..],
    ] {
        let out = run_ord_in_process(&ord, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        let err = stderr(&out);
        assert!(err.contains("object_format mismatch"), "{args:?}: {err}");
        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{args:?} must not modify .ord on format mismatch"
        );
    }
}

#[cfg(unix)]
#[test]
fn symlink_bridge_config_refuses_reconstruction_and_preserves_ord() {
    use std::os::unix::fs::symlink;

    let ord = setup_colocated_sha1("bridge-cfg-symlink");
    let ord_dir = ord.work().join(".ord");
    let config_path = ord_dir.join("git").join("config");
    let target = ord.dir().join("outside-target.txt");
    fs::write(&target, b"do not overwrite\n").unwrap();

    fs::remove_file(&config_path).unwrap();
    symlink(&target, &config_path).unwrap();
    let before = snapshot_tree(&ord_dir);

    // 1. `ord doctor --fix --yes` refuses symlink and leaves `.ord/` and target untouched.
    let doc_fix = run_ord_in_process(&ord, &["doctor", "--fix", "--yes"]);
    assert_eq!(doc_fix.status.code(), Some(1), "{doc_fix:?}");
    let doc_out = stdout(&doc_fix);
    assert!(doc_out.contains("symlink"), "{doc_out}");
    assert!(
        !doc_out.contains("working_copy_cache"),
        "unexpected working_copy_cache error: {doc_out}"
    );
    assert!(
        fs::symlink_metadata(&config_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must remain untouched"
    );
    assert_eq!(fs::read(&target).unwrap(), b"do not overwrite\n");
    assert_eq!(before, snapshot_tree(&ord_dir));

    // 2. `ord verify --repair --dry-run` and `--yes` refuse symlink and leave `.ord/` untouched.
    for args in [
        &["verify", "--repair", "--dry-run"][..],
        &["verify", "--repair", "--yes"][..],
    ] {
        let out = run_ord_in_process(&ord, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        let err = stderr(&out);
        assert!(err.contains("symlink"), "{args:?}: {err}");
        assert!(
            fs::symlink_metadata(&config_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink must remain untouched after {args:?}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"do not overwrite\n");
        assert_eq!(before, snapshot_tree(&ord_dir));
    }
}
