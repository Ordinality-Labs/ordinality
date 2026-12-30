//! Integration tests for `.ord/rebase-state` detection, backup-and-remove
//! repair (`ord doctor`, `ord verify`, `ord verify --repair`), and forced
//! abort (`ord rebase --abort --force`) in primary and secondary workspaces.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_test_support::OrdHarness;

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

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

fn clear_entry(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path).unwrap(),
        Ok(_) => fs::remove_file(path).unwrap(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => panic!("failed to inspect {}: {err}", path.display()),
    }
}

fn assert_rebase_state_hint(stderr: &str, label: &str) {
    assert!(
        stderr.contains("ord doctor"),
        "{label}: missing ord doctor hint: {stderr}"
    );
    assert!(
        stderr.contains("ord verify --repair"),
        "{label}: missing ord verify --repair hint: {stderr}"
    );
    assert!(
        stderr.contains("ord rebase --abort --force"),
        "{label}: missing ord rebase --abort --force hint: {stderr}"
    );
}

#[test]
fn corrupt_rebase_state_recovery_via_doctor_verify_repair_and_force_abort() {
    let ord = OrdHarness::shared("corrupt-rebase-state-recovery-full");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save v1");
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "second"]), "save v2");

    let ord_dir = ord.work().join(".ord");
    let rebase_path = ord_dir.join("rebase-state");

    enum EntryKind {
        Bytes(Vec<u8>),
        Dir,
        #[cfg(unix)]
        Symlink,
    }

    let external_target = ord.work().parent().unwrap().join("external-rebase-target");
    fs::write(&external_target, b"preserve me\n").unwrap();

    let cases: Vec<(&str, EntryKind)> = vec![
        (
            "schema-invalid",
            EntryKind::Bytes(b"schema=pqvcs/rebase-state/v999\n".to_vec()),
        ),
        (
            "malformed",
            EntryKind::Bytes(b"schema=pqvcs/rebase-state/v1\noriginal_view=bad-oid\n".to_vec()),
        ),
        ("non-utf8", EntryKind::Bytes(vec![0xff, 0xfe, 0x00, 0x01])),
        (
            "oversized",
            EntryKind::Bytes(vec![b'x'; 4 * 1024 * 1024 + 1]),
        ),
        ("directory", EntryKind::Dir),
        #[cfg(unix)]
        ("symlink", EntryKind::Symlink),
    ];

    for (label, kind) in &cases {
        clear_entry(&rebase_path);
        match kind {
            EntryKind::Bytes(bytes) => fs::write(&rebase_path, bytes).unwrap(),
            EntryKind::Dir => {
                fs::create_dir(&rebase_path).unwrap();
                fs::write(rebase_path.join("nested"), b"data\n").unwrap();
            }
            #[cfg(unix)]
            EntryKind::Symlink => {
                std::os::unix::fs::symlink(&external_target, &rebase_path).unwrap();
            }
        }

        // 1. `ord status` and `ord status --json` remain fail-fast with the dedicated hint.
        let status_out = ord.run_in_process(["status"]);
        assert_eq!(status_out.status.code(), Some(1), "{label}: status");
        let status_err = String::from_utf8(status_out.stderr).unwrap();
        assert!(
            status_err.contains("corrupt local metadata"),
            "{label}: {status_err}"
        );
        assert_rebase_state_hint(&status_err, &format!("{label} status"));

        let status_json = ord.run_in_process(["status", "--json"]);
        assert_eq!(status_json.status.code(), Some(1), "{label}: status --json");
        let status_json_err = String::from_utf8(status_json.stderr).unwrap();
        assert!(
            status_json_err.contains("\"kind\":\"corrupt_local_metadata\""),
            "{label}: {status_json_err}"
        );
        assert_rebase_state_hint(&status_json_err, &format!("{label} status --json"));

        // 2. `ord rebase --abort` without `--force` fails with the dedicated hint and keeps the entry.
        let abort_out = ord.run_in_process(["rebase", "--abort"]);
        assert_eq!(abort_out.status.code(), Some(1), "{label}: rebase --abort");
        let abort_err = String::from_utf8(abort_out.stderr).unwrap();
        assert!(
            abort_err.contains("corrupt local metadata"),
            "{label}: {abort_err}"
        );
        assert_rebase_state_hint(&abort_err, &format!("{label} rebase --abort"));
        assert!(
            fs::symlink_metadata(&rebase_path).is_ok(),
            "{label}: rebase --abort without --force must not delete .ord/rebase-state"
        );

        // 3. `ord doctor --strict` and `ord verify` detect corruption without mutating `.ord/`.
        let before = snapshot_tree(&ord_dir);
        let doc_out = ord.run_in_process(["doctor", "--strict"]);
        assert_eq!(doc_out.status.code(), Some(1), "{label}: doctor --strict");
        let doc_stdout = String::from_utf8(doc_out.stdout).unwrap();
        assert!(
            doc_stdout.contains("rebase-state"),
            "{label}: doctor stdout: {doc_stdout}"
        );

        let verify_out = ord.run_in_process(["verify"]);
        assert_eq!(verify_out.status.code(), Some(1), "{label}: verify");
        let verify_err = String::from_utf8(verify_out.stderr).unwrap();
        assert!(
            verify_err.contains("corrupt local metadata"),
            "{label}: {verify_err}"
        );
        assert_rebase_state_hint(&verify_err, &format!("{label} verify"));

        // 4. `ord verify --repair --dry-run` lists `.ord/rebase-state` and warns about pre-rebase view.
        let dry_out = ord.run_in_process(["verify", "--repair", "--dry-run"]);
        assert_ok(&dry_out, &format!("verify --repair --dry-run ({label})"));
        let dry_stdout = String::from_utf8(dry_out.stdout).unwrap();
        assert!(
            dry_stdout.contains(".ord/rebase-state"),
            "{label}: {dry_stdout}"
        );
        assert!(
            dry_stdout.contains("cannot restore the pre-rebase view automatically"),
            "{label}: {dry_stdout}"
        );
        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{label}: read-only commands must not mutate .ord"
        );
    }

    // 5. `ord verify --repair --yes` backs up `.ord/` and removes regular file, directory, and symlink.
    let repair_kinds: Vec<(&str, EntryKind)> = vec![
        ("file", EntryKind::Bytes(b"corrupt\n".to_vec())),
        ("directory", EntryKind::Dir),
        #[cfg(unix)]
        ("symlink", EntryKind::Symlink),
    ];
    for (label, kind) in &repair_kinds {
        clear_entry(&rebase_path);
        match kind {
            EntryKind::Bytes(bytes) => fs::write(&rebase_path, bytes).unwrap(),
            EntryKind::Dir => {
                fs::create_dir(&rebase_path).unwrap();
                fs::write(rebase_path.join("child"), b"x").unwrap();
            }
            #[cfg(unix)]
            EntryKind::Symlink => {
                std::os::unix::fs::symlink(&external_target, &rebase_path).unwrap();
            }
        }

        let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
        assert_ok(&rep, &format!("verify --repair --yes ({label})"));
        let rep_stdout = String::from_utf8(rep.stdout).unwrap();
        let rep_stderr = String::from_utf8(rep.stderr).unwrap();
        assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
        assert!(rep_stdout.contains(".ord/backups/"), "{rep_stdout}");
        assert!(rep_stdout.contains(".ord/rebase-state"), "{rep_stdout}");
        assert!(
            rep_stderr.contains("cannot be restored automatically")
                && rep_stderr.contains("ord status"),
            "{label}: expected post-repair warning on stderr: {rep_stderr}"
        );
        assert!(
            fs::symlink_metadata(&rebase_path).is_err(),
            "{label}: .ord/rebase-state must be removed"
        );
        assert_eq!(
            fs::read(&external_target).unwrap(),
            b"preserve me\n",
            "{label}: external symlink target must remain intact"
        );
        assert_ok(
            &ord.run_in_process(["status"]),
            &format!("status after repair ({label})"),
        );
        assert_ok(
            &ord.run_in_process(["verify"]),
            &format!("verify after repair ({label})"),
        );
        assert_ok(
            &ord.run_in_process(["doctor", "--strict"]),
            &format!("doctor after repair ({label})"),
        );
    }

    // 6. `ord rebase --abort --force` removes corrupt file, directory, and symlink,
    //    leaves working copy unchanged, prints a warning, and unblocks status + future rebases.
    fs::write(ord.work().join("a.txt"), b"unsaved local edit\n").unwrap();
    for (label, kind) in &repair_kinds {
        clear_entry(&rebase_path);
        match kind {
            EntryKind::Bytes(bytes) => fs::write(&rebase_path, bytes).unwrap(),
            EntryKind::Dir => {
                fs::create_dir(&rebase_path).unwrap();
                fs::write(rebase_path.join("child"), b"x").unwrap();
            }
            #[cfg(unix)]
            EntryKind::Symlink => {
                std::os::unix::fs::symlink(&external_target, &rebase_path).unwrap();
            }
        }

        let force_abort = ord.run_in_process(["rebase", "--abort", "--force"]);
        assert_ok(&force_abort, &format!("rebase --abort --force ({label})"));
        let force_stderr = String::from_utf8(force_abort.stderr).unwrap();
        assert!(
            force_stderr.contains("left unchanged") && force_stderr.contains("ord status"),
            "{label}: expected warning on stderr: {force_stderr}"
        );
        assert!(
            fs::symlink_metadata(&rebase_path).is_err(),
            "{label}: .ord/rebase-state must be removed by --abort --force"
        );
        assert_eq!(
            fs::read(ord.work().join("a.txt")).unwrap(),
            b"unsaved local edit\n",
            "{label}: working copy must remain unchanged"
        );
        assert_eq!(
            fs::read(&external_target).unwrap(),
            b"preserve me\n",
            "{label}: external symlink target must remain intact"
        );
        assert_ok(
            &ord.run_in_process(["status"]),
            &format!("status after force abort ({label})"),
        );
    }

    // Future rebases are unblocked after forced abort.
    assert_ok(
        &ord.run_in_process(["save", "-m", "after force abort"]),
        "save after force abort",
    );
    assert_ok(
        &ord.run_in_process(["rebase", "-r", "@-", "-d", "@--", "--dry-run"]),
        "rebase dry-run after force abort",
    );
}

#[test]
fn corrupt_rebase_state_in_secondary_workspace_detected_and_repaired() {
    let ord = OrdHarness::shared("corrupt-rebase-state-secondary-ws");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ws2 = ord.work().parent().unwrap().join("ws2");
    assert_ok(
        &ord.run_in_process(["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"]),
        "workspace add ws2",
    );
    let ws2_arg = ws2.to_str().unwrap();
    let ws2_rebase_path = ws2.join(".ord/rebase-state");
    fs::write(&ws2_rebase_path, b"corrupt-secondary-rebase-state\n").unwrap();

    // Primary workspace stays healthy; secondary workspace detects corruption.
    assert_ok(
        &ord.run_in_process(["doctor", "--strict"]),
        "primary doctor unaffected",
    );
    let ws2_doc = ord.run_in_process(["-C", ws2_arg, "doctor", "--strict"]);
    assert_eq!(ws2_doc.status.code(), Some(1), "ws2 doctor must exit 1");
    let ws2_doc_stdout = String::from_utf8(ws2_doc.stdout).unwrap();
    assert!(ws2_doc_stdout.contains("rebase-state"), "{ws2_doc_stdout}");

    let ws2_verify = ord.run_in_process(["-C", ws2_arg, "verify"]);
    assert_eq!(ws2_verify.status.code(), Some(1), "ws2 verify must exit 1");
    let ws2_verify_err = String::from_utf8(ws2_verify.stderr).unwrap();
    assert_rebase_state_hint(&ws2_verify_err, "ws2 verify");

    // Workspace-local repair backs up ws2/.ord and removes ws2/.ord/rebase-state.
    let ws2_rep = ord.run_in_process(["-C", ws2_arg, "verify", "--repair", "--yes"]);
    assert_ok(&ws2_rep, "ws2 verify --repair --yes");
    assert!(
        !ws2_rebase_path.exists(),
        "ws2/.ord/rebase-state must be removed"
    );
    let has_ws2_backup = fs::read_dir(ws2.join(".ord/backups"))
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("repair-"));
    assert!(has_ws2_backup, "expected backup under ws2/.ord/backups/");

    assert_ok(
        &ord.run_in_process(["-C", ws2_arg, "status"]),
        "ws2 status after repair",
    );
    assert_ok(
        &ord.run_in_process(["-C", ws2_arg, "verify"]),
        "ws2 verify after repair",
    );
}
