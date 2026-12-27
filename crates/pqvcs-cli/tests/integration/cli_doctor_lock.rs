//! Integration tests for `ord doctor` lock holder diagnostics and self-healing
//! `.ord/lock` recovery in primary and secondary workspaces.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;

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

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn doctor_does_not_hang_behind_active_writer_lock() {
    let ord = OrdHarness::shared("doctor-nonblocking-lock");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    // Hold an exclusive write lock on `.ord/lock` with a command label containing
    // terminal escape bytes, then invoke `ord doctor` and `ord doctor --json`.
    let _write_lock = Repo::open_with_options(
        &ord.work(),
        LockMode::Write,
        None,
        Some("save\x1b[31m--evil"),
    )
    .unwrap();
    let expected_pid = std::process::id();

    let human_out = ord.run_in_process(["doctor"]);
    assert_ok(&human_out, "doctor while write lock held");
    let human_stdout = String::from_utf8(human_out.stdout).unwrap();
    assert!(
        human_stdout.contains(&format!("pid {expected_pid}")),
        "expected holder pid in human output:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("command 'save\\x1b[31m--evil'"),
        "expected escaped holder command in human output:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("since unix "),
        "expected holder timestamp in human output:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains('\x1b'),
        "human output must escape control bytes:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'ord doctor'"),
        "doctor must not emit circular 'next: run ord doctor':\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'wait "),
        "doctor must not wrap advisory prose in next: run '...':\n{human_stdout}"
    );
    assert!(
        human_stdout.contains(&format!("next: wait for pid {expected_pid}")),
        "expected non-circular advisory guidance in human output:\n{human_stdout}"
    );

    let out = ord.run_in_process(["doctor", "--json"]);
    assert_ok(&out, "doctor --json while write lock held");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"class\":\"stale_lock_or_root\""),
        "{stdout}"
    );
    assert!(stdout.contains("\".ord/lock\""), "{stdout}");
    assert!(
        stdout.contains(&format!("pid {expected_pid}")),
        "expected holder pid in JSON output:\n{stdout}"
    );
    assert!(
        stdout.contains("command 'save\\\\x1b[31m--evil'"),
        "expected escaped holder command in JSON output:\n{stdout}"
    );
    assert!(
        stdout.contains("since unix "),
        "expected holder timestamp in JSON output:\n{stdout}"
    );
    assert!(
        !stdout.contains("\"recovery_command\":\"ord doctor\""),
        "JSON output must not emit circular recovery_command 'ord doctor':\n{stdout}"
    );
}

#[test]
fn missing_lock_reports_read_only_in_doctor_and_self_heals_in_primary_and_secondary_workspaces() {
    let ord = OrdHarness::shared("missing-lock-self-heal");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ws2 = ord.work().parent().unwrap().join("ws2");
    assert_ok(
        &ord.run_in_process(["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"]),
        "workspace add ws2",
    );

    for (label, ws_root) in [("primary", ord.work()), ("secondary", ws2)] {
        let ws_arg = ws_root.to_str().unwrap();
        let ord_dir = ws_root.join(".ord");
        let lock_path = ord_dir.join("lock");
        fs::remove_file(&lock_path).unwrap();
        assert!(!lock_path.exists());

        let before = snapshot_tree(&ord_dir);
        let doctor_human = ord.run_in_process(["-C", ws_arg, "doctor"]);
        assert_ok(
            &doctor_human,
            &format!("doctor in {label} with missing lock"),
        );
        let human_stdout = String::from_utf8(doctor_human.stdout).unwrap();
        assert!(
            human_stdout.contains("repository lock file (.ord/lock) is missing"),
            "{label}: {human_stdout}"
        );
        assert!(
            human_stdout.contains("ord status") && human_stdout.contains("ord verify"),
            "{label}: {human_stdout}"
        );

        let doctor_json = ord.run_in_process(["-C", ws_arg, "doctor", "--json"]);
        assert_ok(
            &doctor_json,
            &format!("doctor --json in {label} with missing lock"),
        );
        let json_stdout = String::from_utf8(doctor_json.stdout).unwrap();
        assert!(
            json_stdout.contains("\"class\":\"stale_lock_or_root\"")
                && json_stdout.contains("\".ord/lock\""),
            "{label}: {json_stdout}"
        );

        let after = snapshot_tree(&ord_dir);
        assert_eq!(
            before, after,
            "{label}: ord doctor must modify zero bytes under .ord when .ord/lock is missing"
        );
        assert!(
            !lock_path.exists(),
            "{label}: ord doctor must not recreate .ord/lock"
        );

        // `ord status` recreates `.ord/lock` and exits 0.
        let status_out = ord.run_in_process(["-C", ws_arg, "status"]);
        assert_ok(&status_out, &format!("status in {label} with missing lock"));
        assert!(
            lock_path.is_file(),
            "{label}: ord status must recreate .ord/lock"
        );

        // Delete again and verify `ord verify` also recreates `.ord/lock` and exits 0.
        fs::remove_file(&lock_path).unwrap();
        let verify_out = ord.run_in_process(["-C", ws_arg, "verify"]);
        assert_ok(&verify_out, &format!("verify in {label} with missing lock"));
        assert!(
            lock_path.is_file(),
            "{label}: ord verify must recreate .ord/lock"
        );

        // Delete again and verify `ord save` also recreates `.ord/lock` and exits 0.
        fs::remove_file(&lock_path).unwrap();
        fs::write(
            ws_root.join(format!("after-missing-lock-{label}.txt")),
            b"saved\n",
        )
        .unwrap();
        let save_out = ord.run_in_process(["-C", ws_arg, "save", "-m", &format!("save {label}")]);
        assert_ok(&save_out, &format!("save in {label} with missing lock"));
        assert!(
            lock_path.is_file(),
            "{label}: ord save must recreate .ord/lock"
        );
    }
}

#[test]
fn doctor_fix_dry_run_requires_yes_repairs_safe_classes_and_skips_foreign_paths() {
    let ord = OrdHarness::new("doctor-fix-safe-classes");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let dot_git = ord.work().join(".git");

    // 1. Missing `.ord/lock`.
    let lock_path = ord_dir.join("lock");
    fs::remove_file(&lock_path).unwrap();
    assert!(!lock_path.exists());

    // 2. Unheld stale agent run lock not recorded in oplog.
    let stale_run_dir = ord_dir
        .join("runs")
        .join("dddddddddddddddddddddddddddddddd");
    fs::create_dir_all(&stale_run_dir).unwrap();
    let stale_run_active = stale_run_dir.join("active");
    fs::write(&stale_run_active, b"").unwrap();

    // 3. Stale colocated Git lock file.
    let git_lock = dot_git.join("index.lock");
    fs::write(&git_lock, b"stale").unwrap();

    // 4. Missing native-path linked workspace entry.
    let missing_ws_dir = ord_dir.join("workspaces").join("missingws");
    fs::create_dir_all(&missing_ws_dir).unwrap();
    fs::write(
        missing_ws_dir.join("root"),
        ord.work()
            .join("does-not-exist-ws")
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();

    // 5. Foreign OS path linked workspace entry (must be refused by --fix).
    let foreign_ws_dir = ord_dir.join("workspaces").join("foreignws");
    fs::create_dir_all(&foreign_ws_dir).unwrap();
    let foreign_path = if cfg!(windows) {
        "/mnt/c/Users/dev/foreign-ws\n"
    } else {
        "C:\\Users\\dev\\foreign-ws\n"
    };
    fs::write(foreign_ws_dir.join("root"), foreign_path.as_bytes()).unwrap();

    let ord_before = snapshot_tree(&ord_dir);
    let git_before = snapshot_tree(&dot_git);

    // Dry-run human + JSON: lists all 4 planned repairs and the skipped foreign path, mutates nothing.
    let dry_human = ord.run(["doctor", "--fix", "--dry-run"]);
    assert_ok(&dry_human, "doctor --fix --dry-run");
    let dry_stdout = String::from_utf8(dry_human.stdout).unwrap();
    assert!(dry_stdout.contains("4 planned repair(s)"), "{dry_stdout}");
    assert!(dry_stdout.contains("[plan] .ord/lock"), "{dry_stdout}");
    assert!(
        dry_stdout.contains("[plan] runs/dddddddd/active"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("[plan] .git/index.lock"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("[plan] workspace:missingw"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("[skip] workspace:foreignw"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("Git ") && dry_stdout.contains("available; colocation active"),
        "expected detected Git version in doctor output:\n{dry_stdout}"
    );

    let dry_json = ord.run(["doctor", "--fix", "--dry-run", "--json"]);
    assert_ok(&dry_json, "doctor --fix --dry-run --json");
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_stdout.contains("\"dry_run\":true")
            && dry_json_stdout.contains("\"kind\":\"missing_repo_lock\"")
            && dry_json_stdout.contains("\"kind\":\"stale_agent_run_lock\"")
            && dry_json_stdout.contains("\"kind\":\"stale_git_lock\"")
            && dry_json_stdout.contains("\"kind\":\"missing_linked_workspace\"")
            && dry_json_stdout.contains("\"git_version\":\""),
        "{dry_json_stdout}"
    );

    // Verify dry-run modified zero bytes in `.ord/` and `.git/`.
    assert_eq!(ord_before, snapshot_tree(&ord_dir));
    assert_eq!(git_before, snapshot_tree(&dot_git));

    // Non-interactive `--fix` without `--yes` fails and mutates nothing.
    let needs_yes = ord.run(["doctor", "--fix"]);
    assert_ne!(needs_yes.status.code(), Some(0));
    assert_eq!(ord_before, snapshot_tree(&ord_dir));
    assert_eq!(git_before, snapshot_tree(&dot_git));

    // Apply `--fix --yes --json`: repairs all 4 safe classes, skips foreign OS path.
    let fix_json = ord.run(["doctor", "--fix", "--yes", "--json"]);
    assert_ok(&fix_json, "doctor --fix --yes --json");
    let fix_stdout = String::from_utf8(fix_json.stdout).unwrap();
    assert!(
        fix_stdout.contains("\"dry_run\":false")
            && fix_stdout.contains("\"repaired\":[")
            && fix_stdout.contains("\"kind\":\"missing_repo_lock\"")
            && fix_stdout.contains("\"kind\":\"stale_agent_run_lock\"")
            && fix_stdout.contains("\"kind\":\"stale_git_lock\"")
            && fix_stdout.contains("\"kind\":\"missing_linked_workspace\"")
            && fix_stdout.contains("foreign OS path"),
        "{fix_stdout}"
    );

    assert!(lock_path.is_file(), ".ord/lock must be recreated");
    assert!(
        !stale_run_active.exists(),
        "stale agent run lock must be removed"
    );
    assert!(!git_lock.exists(), "stale .git/index.lock must be removed");
    assert!(
        !missing_ws_dir.exists(),
        "missing linked workspace metadata must be pruned"
    );
    assert!(
        foreign_ws_dir.is_dir(),
        "foreign OS path workspace metadata must NOT be removed"
    );

    // Remove the foreign workspace metadata and confirm trailing read-only scan is clean.
    fs::remove_dir_all(&foreign_ws_dir).unwrap();
    let clean = ord.run(["doctor", "--strict"]);
    assert_ok(&clean, "doctor --strict after repairs");
}

#[test]
fn doctor_fix_refuses_active_writer_and_git_lock_under_contention() {
    let ord = OrdHarness::new("doctor-fix-active-writer");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run(["save", "-m", "initial"]), "save");

    let git_lock = ord.work().join(".git/index.lock");
    fs::write(&git_lock, b"in-flight").unwrap();

    let _write_lock = Repo::open(&ord.work(), LockMode::Write).unwrap();

    let out = ord.run(["doctor", "--fix", "--yes", "--json"]);
    assert_ok(&out, "doctor --fix --yes --json while write lock held");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("\"repaired\":[]"),
        "must not repair anything while active writer holds lock:\n{stdout}"
    );
    assert!(
        stdout.contains("repository lock is actively held by another writer")
            && stdout.contains("active ord writer holds .ord/lock"),
        "expected refusal reasons for active writer and git lock:\n{stdout}"
    );
    assert!(
        git_lock.is_file(),
        ".git/index.lock must not be deleted while an active ord writer holds .ord/lock"
    );
}
