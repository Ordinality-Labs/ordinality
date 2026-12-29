//! Integration tests for corrupt `.ord/rebase-state` detection and recovery
//! via `ord doctor`, `ord verify`, `ord verify --repair`, and
//! `ord rebase --abort --force`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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

fn list_repair_backups(ord_dir: &Path) -> Vec<PathBuf> {
    let backups = ord_dir.join("backups");
    let Ok(entries) = fs::read_dir(&backups) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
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
fn corrupt_rebase_state_recovery_via_doctor_verify_repair_and_force_abort() {
    let ord = OrdHarness::shared("corrupt-rebase-state-recovery");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let rebase_path = ord_dir.join("rebase-state");

    let cases: &[(&str, Option<Vec<u8>>)] = &[
        ("malformed text", Some(b"not-valid-rebase-state\n".to_vec())),
        ("non-utf8", Some(vec![0xff, 0xfe, 0x00, 0x01])),
        ("oversized", Some(vec![b' '; 4 * 1024 * 1024 + 1])),
        ("directory", None),
    ];

    for (label, content) in cases {
        if rebase_path.is_dir() {
            fs::remove_dir_all(&rebase_path).unwrap();
        } else if fs::symlink_metadata(&rebase_path).is_ok() {
            fs::remove_file(&rebase_path).unwrap();
        }
        match content {
            Some(bytes) => fs::write(&rebase_path, bytes).unwrap(),
            None => {
                fs::create_dir(&rebase_path).unwrap();
                fs::write(rebase_path.join("nested"), b"x").unwrap();
            }
        }

        // `ord status` and `ord rebase --abort` without `--force` fail with the rebase-state hint.
        for cmd in [&["status"][..], &["rebase", "--abort"][..]] {
            let out = ord.run_in_process(cmd);
            assert_eq!(out.status.code(), Some(1), "{label} {cmd:?}: must fail");
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(
                stderr.contains("corrupt local metadata"),
                "{label} {cmd:?}: {stderr}"
            );
            assert!(stderr.contains("ord doctor"), "{label} {cmd:?}: {stderr}");
            assert!(
                stderr.contains("ord verify --repair"),
                "{label} {cmd:?}: {stderr}"
            );
            assert!(
                stderr.contains("ord rebase --abort --force"),
                "{label} {cmd:?}: {stderr}"
            );
        }

        // `ord doctor`, `ord doctor --strict`, and `ord verify` detect corruption read-only.
        let before = snapshot_tree(&ord_dir);
        let doc = ord.run_in_process(["doctor"]);
        assert_eq!(doc.status.code(), Some(1), "{label}: doctor must exit 1");
        let doc_stdout = String::from_utf8(doc.stdout).unwrap();
        assert!(doc_stdout.contains("rebase-state"), "{label}: {doc_stdout}");

        let doc_strict = ord.run_in_process(["doctor", "--strict"]);
        assert_eq!(
            doc_strict.status.code(),
            Some(1),
            "{label}: doctor --strict must exit 1"
        );

        let ver = ord.run_in_process(["verify", "--json"]);
        assert_eq!(ver.status.code(), Some(1), "{label}: verify must exit 1");
        let ver_stderr = String::from_utf8(ver.stderr).unwrap();
        assert!(
            ver_stderr.contains("\"kind\":\"corrupt_local_metadata\""),
            "{label}: {ver_stderr}"
        );
        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{label}: doctor and verify must remain read-only"
        );
    }

    // `ord verify --repair --dry-run` (human & JSON) reports `.ord/rebase-state` without mutating.
    fs::remove_dir_all(&rebase_path).unwrap();
    fs::write(&rebase_path, b"schema=pqvcs/rebase-state/v99\n").unwrap();
    let before = snapshot_tree(&ord_dir);

    let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry, "verify --repair --dry-run");
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_stdout.contains(".ord/rebase-state"), "{dry_stdout}");
    assert!(dry_stdout.contains("ord status"), "{dry_stdout}");
    assert_eq!(before, snapshot_tree(&ord_dir));

    let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
    assert_ok(&dry_json, "verify --repair --dry-run --json");
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_stdout.contains(".ord/rebase-state"),
        "{dry_json_stdout}"
    );
    assert_eq!(before, snapshot_tree(&ord_dir));

    // `ord verify --repair --yes` backs up `.ord`, removes `.ord/rebase-state`, and restores health.
    let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&rep, "verify --repair --yes");
    let rep_stdout = String::from_utf8(rep.stdout).unwrap();
    let rep_stderr = String::from_utf8(rep.stderr).unwrap();
    assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/rebase-state"), "{rep_stdout}");
    assert!(rep_stderr.contains("ord status"), "{rep_stderr}");
    assert!(!rebase_path.exists());
    assert_eq!(list_repair_backups(&ord_dir).len(), 1);
    assert_ok(
        &ord.run_in_process(["status"]),
        "status after verify --repair",
    );
    assert_ok(
        &ord.run_in_process(["doctor", "--strict"]),
        "doctor --strict after verify --repair",
    );

    // `ord rebase --abort --force` clears corrupt regular file, directory, and symlink
    // without touching working-copy files, and emits valid JSON under `--json`.
    fs::write(ord.work().join("a.txt"), b"uncommitted-work\n").unwrap();

    // 1. Corrupt regular file (human output).
    fs::write(&rebase_path, b"garbage\n").unwrap();
    let force_abort = ord.run_in_process(["rebase", "--abort", "--force"]);
    assert_ok(&force_abort, "rebase --abort --force on regular file");
    let abort_stderr = String::from_utf8(force_abort.stderr).unwrap();
    assert!(
        abort_stderr.contains("working copy was left unchanged"),
        "{abort_stderr}"
    );
    assert!(abort_stderr.contains("ord status"), "{abort_stderr}");
    assert!(abort_stderr.contains("ord undo"), "{abort_stderr}");
    assert!(!rebase_path.exists());
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"uncommitted-work\n"
    );
    assert_ok(&ord.run_in_process(["status"]), "status after force abort");

    // 2. Directory at `.ord/rebase-state` (`--json` output).
    fs::create_dir(&rebase_path).unwrap();
    fs::write(rebase_path.join("child"), b"data").unwrap();
    let force_abort_json = ord.run_in_process(["rebase", "--abort", "--force", "--json"]);
    assert_ok(&force_abort_json, "rebase --abort --force --json on dir");
    let json_stdout = String::from_utf8(force_abort_json.stdout).unwrap();
    assert!(json_stdout.contains("\"ok\":true"), "{json_stdout}");
    assert!(json_stdout.contains("\"aborted\":true"), "{json_stdout}");
    assert!(json_stdout.contains("\"forced\":true"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"working_copy_unchanged\":true"),
        "{json_stdout}"
    );
    assert!(!rebase_path.exists());
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"uncommitted-work\n"
    );
    assert_ok(
        &ord.run_in_process(["status"]),
        "status after force abort on dir",
    );

    // 3. Symlink at `.ord/rebase-state`: unlinked without touching target outside `.ord/`.
    #[cfg(unix)]
    {
        let external = ord.work().join("keep-external.txt");
        fs::write(&external, b"do-not-delete\n").unwrap();
        std::os::unix::fs::symlink(&external, &rebase_path).unwrap();
        let force_abort_link = ord.run_in_process(["rebase", "--abort", "--force"]);
        assert_ok(&force_abort_link, "rebase --abort --force on symlink");
        assert!(fs::symlink_metadata(&rebase_path).is_err());
        assert_eq!(fs::read(&external).unwrap(), b"do-not-delete\n");
        assert_eq!(
            fs::read(ord.work().join("a.txt")).unwrap(),
            b"uncommitted-work\n"
        );
        assert_ok(
            &ord.run_in_process(["status"]),
            "status after force abort on symlink",
        );
    }
}
