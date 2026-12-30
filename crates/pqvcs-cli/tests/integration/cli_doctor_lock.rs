//! Integration tests for `ord doctor` lock holder diagnostics and self-healing
//! `.ord/lock` recovery in primary and secondary workspaces.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::OrdHarness;

const BRIDGE_INDEX_LOCK_CONTENT: &[u8] = b"ord-index-lock/v1\npid = 999999\nsequence = 1\n";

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
    let ord = OrdHarness::shared("doctor-fix-safe-classes");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run_in_process(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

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

    // 3. Stale Bridge-owned colocated Git lock file.
    let git_lock = dot_git.join("index.lock");
    fs::write(&git_lock, BRIDGE_INDEX_LOCK_CONTENT).unwrap();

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

    // Read-only `ord doctor` recommends `ord doctor --fix` for Bridge-owned `.git/index.lock`.
    let scan_json = ord.run_in_process(["doctor", "--json"]);
    assert_ok(&scan_json, "doctor --json with bridge-owned git lock");
    let scan_json_stdout = String::from_utf8(scan_json.stdout).unwrap();
    assert!(
        scan_json_stdout.contains("\".git/index.lock\"")
            && scan_json_stdout.contains("\"recovery_command\":\"ord doctor --fix\""),
        "expected ord doctor --fix recovery command for Bridge-owned .git/index.lock:\n{scan_json_stdout}"
    );
    assert_eq!(ord_before, snapshot_tree(&ord_dir));
    assert_eq!(git_before, snapshot_tree(&dot_git));

    // Dry-run human + JSON: lists all 4 planned repairs and the skipped foreign path, mutates nothing.
    let dry_human = ord.run_in_process(["doctor", "--fix", "--dry-run"]);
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

    let dry_json = ord.run_in_process(["doctor", "--fix", "--dry-run", "--json"]);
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
    let needs_yes = ord.run_in_process(["doctor", "--fix"]);
    assert_ne!(needs_yes.status.code(), Some(0));
    assert_eq!(ord_before, snapshot_tree(&ord_dir));
    assert_eq!(git_before, snapshot_tree(&dot_git));

    // Apply `--fix --yes --json`: repairs all 4 safe classes, skips foreign OS path.
    let fix_json = ord.run_in_process(["doctor", "--fix", "--yes", "--json"]);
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
    let clean = ord.run_in_process(["doctor", "--strict"]);
    assert_ok(&clean, "doctor --strict after repairs");
}

#[test]
fn doctor_fix_refuses_active_writer_and_git_lock_under_contention() {
    let ord = OrdHarness::shared("doctor-fix-active-writer");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run_in_process(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let git_lock = ord.work().join(".git/index.lock");
    fs::write(&git_lock, BRIDGE_INDEX_LOCK_CONTENT).unwrap();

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
        "expected refusal reasons for active writer and bridge-owned git lock:\n{stdout}"
    );
    assert!(
        git_lock.is_file(),
        "Bridge-owned .git/index.lock must not be deleted while an active ord writer holds .ord/lock"
    );
}

#[test]
fn doctor_fix_preserves_foreign_git_locks_even_when_open_without_flock() {
    let ord = OrdHarness::shared("doctor-fix-foreign-git-locks");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run_in_process(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let dot_git = ord.work().join(".git");
    let foreign_locks: [(&str, &[u8]); 3] = [
        ("index.lock", b"DIRC\x00\x00\x00\x02in-flight"),
        ("HEAD.lock", b"ref: refs/heads/main\n"),
        ("packed-refs.lock", b"# pack-refs with: peeled\n"),
    ];

    // Simulate Git's `O_CREAT | O_EXCL` dotlocks held open without OS advisory locks.
    let mut open_handles = Vec::new();
    for (name, bytes) in foreign_locks {
        let path = dot_git.join(name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        f.write_all(bytes).unwrap();
        open_handles.push(f);
    }

    let dry_human = ord.run_in_process(["doctor", "--fix", "--dry-run"]);
    assert_ok(&dry_human, "doctor --fix --dry-run with foreign git locks");
    let dry_stdout = String::from_utf8(dry_human.stdout).unwrap();
    assert!(
        dry_stdout.contains("no auto-repairable items found"),
        "foreign Git locks must never be planned for auto-repair:\n{dry_stdout}"
    );
    for (name, _) in foreign_locks {
        assert!(
            dry_stdout.contains(&format!("[skip] .git/{name}"))
                && dry_stdout.contains(&format!(
                    "confirm no Git process is running, then delete '.git/{name}'"
                )),
            "expected skipped manual guidance for .git/{name}:\n{dry_stdout}"
        );
    }

    let fix_human = ord.run_in_process(["doctor", "--fix", "--yes"]);
    assert_ok(&fix_human, "doctor --fix --yes with foreign git locks");
    let fix_human_stdout = String::from_utf8(fix_human.stdout).unwrap();
    assert!(
        fix_human_stdout.contains("doctor --fix: nothing auto-repaired"),
        "expected nothing auto-repaired in human output:\n{fix_human_stdout}"
    );
    assert!(
        fix_human_stdout.contains("repository inspected read-only"),
        "expected read-only banner when zero repairs ran:\n{fix_human_stdout}"
    );
    for (name, _) in foreign_locks {
        assert!(
            fix_human_stdout.contains(&format!("[skip] .git/{name}"))
                && fix_human_stdout.contains(&format!(
                    "confirm no Git process is running, then delete '.git/{name}'"
                )),
            "expected skipped human entry for .git/{name}:\n{fix_human_stdout}"
        );
    }

    let fix_json = ord.run_in_process(["doctor", "--fix", "--yes", "--json"]);
    assert_ok(
        &fix_json,
        "doctor --fix --yes --json with foreign git locks",
    );
    let fix_stdout = String::from_utf8(fix_json.stdout).unwrap();
    assert!(
        fix_stdout.contains("\"planned\":[]") && fix_stdout.contains("\"repaired\":[]"),
        "foreign Git locks must not be planned or repaired:\n{fix_stdout}"
    );
    for (name, expected_bytes) in foreign_locks {
        assert!(
            fix_stdout.contains(&format!("\".git/{name}\""))
                && fix_stdout.contains(&format!(
                    "confirm no Git process is running, then delete '.git/{name}'"
                )),
            "expected skipped JSON entry for .git/{name}:\n{fix_stdout}"
        );
        let path = dot_git.join(name);
        assert!(
            path.is_file(),
            "foreign .git/{name} must remain intact after ord doctor --fix --yes"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            expected_bytes,
            "foreign .git/{name} contents must not be modified"
        );
    }
    drop(open_handles);
}

#[test]
fn doctor_fix_repairs_lock_and_guides_verify_when_oplog_index_fails() {
    let ord = OrdHarness::shared("doctor-fix-degraded-oplog");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    assert_ok(&ord.run_in_process(["init"]), "init colocated");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let dot_git = ord.work().join(".git");
    let lock_path = ord_dir.join("lock");
    let bridge_git_lock = dot_git.join("index.lock");

    // Corrupt a byte inside the first op frame of `.ord/oplog` and clear the
    // derived `.ord/opindex.cache` so `Repo::open_read_only_nonblocking` still
    // opens the repo while `open_index_read_only` fails, delete `.ord/lock`,
    // and plant a stale Bridge-owned `.git/index.lock`.
    let oplog_path = ord_dir.join("oplog");
    let mut oplog_bytes = fs::read(&oplog_path).unwrap();
    assert!(oplog_bytes.len() > 32, "expected non-empty oplog");
    oplog_bytes[24] ^= 0xff;
    fs::write(&oplog_path, &oplog_bytes).unwrap();
    let _ = fs::remove_file(ord_dir.join("opindex.cache"));
    fs::remove_file(&lock_path).unwrap();
    fs::write(&bridge_git_lock, BRIDGE_INDEX_LOCK_CONTENT).unwrap();

    let ord_before = snapshot_tree(&ord_dir);
    let git_before = snapshot_tree(&dot_git);

    let dry_human = ord.run_in_process(["doctor", "--fix", "--dry-run"]);
    assert_eq!(
        dry_human.status.code(),
        Some(1),
        "degraded oplog must still report unhealthy exit code:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry_human.stdout),
        String::from_utf8_lossy(&dry_human.stderr),
    );
    let dry_stdout = String::from_utf8(dry_human.stdout).unwrap();
    assert!(
        dry_stdout.contains("[plan] .ord/lock")
            && dry_stdout.contains("[plan] .git/index.lock")
            && dry_stdout.contains("[skip] oplog_index")
            && dry_stdout.contains("ord verify --repair"),
        "expected planned lock repairs and verify --repair guidance:\n{dry_stdout}"
    );
    assert_eq!(ord_before, snapshot_tree(&ord_dir));
    assert_eq!(git_before, snapshot_tree(&dot_git));

    let fix_json = ord.run_in_process(["doctor", "--fix", "--yes", "--json"]);
    assert_eq!(
        fix_json.status.code(),
        Some(1),
        "degraded oplog remains unhealthy after lock repairs:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fix_json.stdout),
        String::from_utf8_lossy(&fix_json.stderr),
    );
    let fix_stdout = String::from_utf8(fix_json.stdout).unwrap();
    assert!(
        fix_stdout.contains("\"kind\":\"missing_repo_lock\"")
            && fix_stdout.contains("\"kind\":\"stale_git_lock\"")
            && fix_stdout.contains("\"id\":\"oplog_index\"")
            && fix_stdout.contains("ord verify --repair"),
        "expected repaired locks and oplog_index skip guidance:\n{fix_stdout}"
    );
    assert!(
        lock_path.is_file(),
        ".ord/lock must be recreated even when oplog index fails to open"
    );
    assert!(
        !bridge_git_lock.exists(),
        "stale Bridge-owned .git/index.lock must be removed even when oplog index fails to open"
    );
}

#[test]
fn doctor_fix_skips_registered_missing_workspace_and_prunes_unregistered_with_truthful_banner() {
    let ord = OrdHarness::shared("doctor-fix-workspace-registration");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");

    // 1. Registered linked workspace whose root directory is removed from disk.
    let reg_ws_root = ord.work().parent().unwrap().join("regws-root");
    assert_ok(
        &ord.run_in_process([
            "workspace",
            "add",
            reg_ws_root.to_str().unwrap(),
            "--name",
            "regws",
        ]),
        "workspace add regws",
    );
    fs::remove_dir_all(&reg_ws_root).unwrap();
    let reg_ws_meta = ord_dir.join("workspaces").join("regws");
    assert!(
        reg_ws_meta.is_dir(),
        "registered workspace metadata should exist"
    );

    // 2. Unregistered linked workspace metadata whose root directory is missing.
    let unreg_ws_meta = ord_dir.join("workspaces").join("unregws");
    fs::create_dir_all(&unreg_ws_meta).unwrap();
    fs::write(
        unreg_ws_meta.join("root"),
        ord.work()
            .join("missing-unreg-ws")
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();

    // Dry-run plans only the unregistered workspace, skips the registered one, and retains read-only banner.
    let dry_out = ord.run_in_process(["doctor", "--fix", "--dry-run"]);
    assert_ok(&dry_out, "doctor --fix --dry-run");
    let dry_stdout = String::from_utf8(dry_out.stdout).unwrap();
    assert!(dry_stdout.contains("1 planned repair(s)"), "{dry_stdout}");
    assert!(
        dry_stdout.contains("[plan] workspace:unregws"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("[skip] workspace:regws")
            && dry_stdout.contains("ord workspace forget regws"),
        "expected registered workspace skip with forget guidance:\n{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("repository inspected read-only"),
        "dry-run must retain read-only banner:\n{dry_stdout}"
    );

    // Mutating `--fix --yes` prunes unregistered metadata, keeps registered metadata,
    // and replaces the read-only banner with a post-repair banner.
    let fix_out = ord.run_in_process(["doctor", "--fix", "--yes"]);
    assert_ok(&fix_out, "doctor --fix --yes");
    let fix_stdout = String::from_utf8(fix_out.stdout).unwrap();
    assert!(
        fix_stdout.contains("[repaired] workspace:unregws"),
        "{fix_stdout}"
    );
    assert!(
        fix_stdout.contains("[skip] workspace:regws")
            && fix_stdout.contains("ord workspace forget regws"),
        "expected registered workspace skip with forget guidance:\n{fix_stdout}"
    );
    assert!(
        !fix_stdout.contains("repository inspected read-only"),
        "mutating doctor --fix must not claim repository inspected read-only:\n{fix_stdout}"
    );
    assert!(
        fix_stdout.contains("applied 1 repair(s); follow-up scan ran read-only"),
        "expected post-repair banner in human output:\n{fix_stdout}"
    );
    assert!(
        reg_ws_meta.is_dir(),
        "registered workspace metadata must remain intact after doctor --fix --yes"
    );
    assert!(
        !unreg_ws_meta.exists(),
        "unregistered missing workspace metadata must be pruned when current_view loads cleanly"
    );

    // Re-running `--fix --yes --json` reports zero planned/repaired and keeps regws skipped.
    let fix_json = ord.run_in_process(["doctor", "--fix", "--yes", "--json"]);
    assert_ok(&fix_json, "doctor --fix --yes --json");
    let fix_json_stdout = String::from_utf8(fix_json.stdout).unwrap();
    assert!(
        fix_json_stdout.contains("\"planned\":[]")
            && fix_json_stdout.contains("\"repaired\":[]")
            && fix_json_stdout.contains("\"id\":\"workspace:regws\"")
            && fix_json_stdout.contains("ord workspace forget regws"),
        "{fix_json_stdout}"
    );
    assert!(reg_ws_meta.is_dir());

    // Plain read-only `ord doctor` still prints the read-only banner.
    let ro_out = ord.run_in_process(["doctor"]);
    assert_ok(&ro_out, "doctor read-only");
    let ro_stdout = String::from_utf8(ro_out.stdout).unwrap();
    assert!(
        ro_stdout.contains("repository inspected read-only"),
        "read-only doctor must retain read-only banner:\n{ro_stdout}"
    );
}

#[test]
fn doctor_fix_skips_missing_workspace_when_current_view_cannot_be_loaded() {
    let ord = OrdHarness::shared("doctor-fix-unreadable-view");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let unreg_ws_meta = ord_dir.join("workspaces").join("orphanws");
    fs::create_dir_all(&unreg_ws_meta).unwrap();
    fs::write(
        unreg_ws_meta.join("root"),
        ord.work()
            .join("missing-orphan-ws")
            .to_string_lossy()
            .as_bytes(),
    )
    .unwrap();

    // Remove loose objects so `open_index_read_only` still succeeds from `.ord/oplog`
    // while `load_view(repo.store(), view_id)` fails.
    let objects_dir = ord_dir.join("objects");
    for entry in fs::read_dir(&objects_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            fs::remove_dir_all(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
    }

    let fix_json = ord.run_in_process(["doctor", "--fix", "--yes", "--json"]);
    let fix_stdout = String::from_utf8(fix_json.stdout).unwrap();
    assert!(
        fix_stdout.contains("\"repaired\":[]")
            && fix_stdout.contains("\"id\":\"workspace:orphanws\"")
            && fix_stdout.contains("could not load current repository view"),
        "missing workspace must be skipped when current_view cannot be loaded:\n{fix_stdout}"
    );
    assert!(
        unreg_ws_meta.is_dir(),
        ".ord/workspaces/orphanws must remain intact when current_view cannot be loaded"
    );
}

#[test]
fn doctor_help_describes_read_only_default_with_fix_flag() {
    let ord = OrdHarness::shared("doctor-help-text");
    let top_help = ord.run_in_process(["--help"]);
    assert_ok(&top_help, "ord --help");
    let top_stdout = String::from_utf8(top_help.stdout).unwrap();
    assert!(
        !top_stdout.contains("stale locks (read-only)"),
        "ord --help must not label doctor as unconditionally (read-only):\n{top_stdout}"
    );
    assert!(
        top_stdout.contains("read-only by default; supports --fix"),
        "ord --help must state doctor is read-only by default and supports --fix:\n{top_stdout}"
    );

    let sub_help = ord.run_in_process(["doctor", "--help"]);
    assert_ok(&sub_help, "ord doctor --help");
    let sub_stdout = String::from_utf8(sub_help.stdout).unwrap();
    assert!(
        !sub_stdout.contains("stale locks (read-only)"),
        "ord doctor --help must not label doctor as unconditionally (read-only):\n{sub_stdout}"
    );
    assert!(
        sub_stdout.contains("read-only by default; supports --fix"),
        "ord doctor --help must state doctor is read-only by default and supports --fix:\n{sub_stdout}"
    );
}

#[test]
fn linked_worktree_stale_packed_refs_and_index_locks_detected_and_handled() {
    let ord = OrdHarness::shared("linked-wt-git-locks");
    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");
    pqvcs_cli_test_support::git::append_git_config(
        &ord,
        "\n[user]\n\tname = Test User\n\temail = test@example.com\n",
    );
    fs::write(ord.work().join("base.txt"), b"hello\n").unwrap();
    let add = std::process::Command::new("git")
        .args(["add", "base.txt"])
        .current_dir(ord.work())
        .output()
        .unwrap();
    assert!(add.status.success(), "{add:?}");
    let commit = std::process::Command::new("git")
        .args(["commit", "-q", "-m", "initial"])
        .current_dir(ord.work())
        .output()
        .unwrap();
    assert!(commit.status.success(), "{commit:?}");

    let wt_root = ord.work().parent().unwrap().join("linked-wt");
    let wt_add = std::process::Command::new("git")
        .args([
            "worktree",
            "add",
            "-b",
            "wt-lock-branch",
            wt_root.to_str().unwrap(),
            "HEAD",
        ])
        .current_dir(ord.work())
        .output()
        .unwrap();
    assert!(wt_add.status.success(), "{wt_add:?}");

    let run_wt = |args: &[&str]| ord.command_in(&wt_root, args).output().unwrap();

    assert_ok(&run_wt(&["init"]), "init colocated worktree");
    fs::write(wt_root.join("wt.txt"), b"worktree\n").unwrap();
    assert_ok(&run_wt(&["save", "-m", "wt save"]), "wt save");

    let git_dirs = pqvcs_cli_core::git_dirs::resolve_git_dirs(&wt_root).unwrap();
    assert!(git_dirs.is_linked_worktree);
    assert_ne!(git_dirs.git_dir, git_dirs.common_dir);

    // 1. Stale `common_dir/packed-refs.lock` must be detected by `ord orphan`,
    //    block `ord gc`, and be detected (and skipped as foreign) by `ord doctor --fix`.
    let packed_refs_lock = git_dirs.packed_refs_lock_path();
    fs::write(&packed_refs_lock, b"# pack-refs with: peeled\n").unwrap();

    let orphan_out = run_wt(&["doctor", "--json"]);
    assert_ok(
        &orphan_out,
        "doctor --json with common_dir/packed-refs.lock",
    );
    let orphan_stdout = String::from_utf8(orphan_out.stdout).unwrap();
    assert!(
        orphan_stdout.contains(".git/packed-refs.lock"),
        "ord doctor must report common_dir/packed-refs.lock in linked worktree:\n{orphan_stdout}"
    );

    let gc_out = run_wt(&["gc"]);
    assert!(
        !gc_out.status.success(),
        "ord gc must refuse to run when common_dir/packed-refs.lock is present:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&gc_out.stdout),
        String::from_utf8_lossy(&gc_out.stderr),
    );
    let gc_stderr = String::from_utf8_lossy(&gc_out.stderr);
    assert!(
        gc_stderr.contains(".git/packed-refs.lock"),
        "ord gc refusal must cite .git/packed-refs.lock:\n{gc_stderr}"
    );

    let doctor_out = run_wt(&["doctor", "--fix", "--yes", "--json"]);
    assert_ok(
        &doctor_out,
        "doctor --fix --yes --json with common_dir/packed-refs.lock",
    );
    let doctor_stdout = String::from_utf8(doctor_out.stdout).unwrap();
    assert!(
        doctor_stdout.contains("\"id\":\".git/packed-refs.lock\"")
            && doctor_stdout.contains("foreign Git lock file is not owned by Ordinality"),
        "ord doctor --fix must detect common_dir/packed-refs.lock and refuse auto-removal as foreign:\n{doctor_stdout}"
    );
    assert!(
        packed_refs_lock.is_file(),
        "foreign common_dir/packed-refs.lock must not be auto-removed"
    );
    fs::remove_file(&packed_refs_lock).unwrap();

    // 2. Stale Bridge-owned `git_dir/index.lock` in the linked worktree must be
    //    detected by `ord orphan`, block `ord gc`, and be removed by `ord doctor --fix`.
    let index_lock = git_dirs.index_lock_path();
    fs::write(&index_lock, BRIDGE_INDEX_LOCK_CONTENT).unwrap();

    let orphan_idx = run_wt(&["doctor", "--json"]);
    assert_ok(&orphan_idx, "doctor --json with git_dir/index.lock");
    let orphan_idx_stdout = String::from_utf8(orphan_idx.stdout).unwrap();
    assert!(
        orphan_idx_stdout.contains(".git/index.lock"),
        "ord doctor must report git_dir/index.lock in linked worktree:\n{orphan_idx_stdout}"
    );

    let gc_idx = run_wt(&["gc"]);
    assert!(
        !gc_idx.status.success(),
        "ord gc must refuse to run when git_dir/index.lock is present"
    );

    let doctor_idx = run_wt(&["doctor", "--fix", "--yes", "--json"]);
    assert_ok(
        &doctor_idx,
        "doctor --fix --yes --json with Bridge-owned git_dir/index.lock",
    );
    let doctor_idx_stdout = String::from_utf8(doctor_idx.stdout).unwrap();
    assert!(
        doctor_idx_stdout.contains("\"repaired\":[{\"id\":\".git/index.lock\""),
        "ord doctor --fix must repair Bridge-owned git_dir/index.lock:\n{doctor_idx_stdout}"
    );
    assert!(
        !index_lock.exists(),
        "Bridge-owned git_dir/index.lock must be removed after doctor --fix"
    );
}
