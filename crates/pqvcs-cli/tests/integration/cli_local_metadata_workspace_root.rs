//! Integration tests for corrupt `.ord/workspaces/<name>/root` detection,
//! repair, and `ord workspace remove --force` handling.

use std::fs;

use pqvcs_cli_test_support::OrdHarness;

use super::cli_local_metadata_unification::{assert_ok, contains_rel_path, snapshot_tree};

#[test]
fn corrupt_workspace_root_detected_and_repaired_across_corruption_modes() {
    #[derive(Clone, Copy)]
    enum CorruptionMode {
        InvalidUtf8,
        Oversized,
        NonRegular,
    }

    let cases = [
        ("invalid-utf8", CorruptionMode::InvalidUtf8),
        ("oversized", CorruptionMode::Oversized),
        ("non-regular", CorruptionMode::NonRegular),
    ];

    for (label, mode) in cases {
        let ord = OrdHarness::shared(&format!("corrupt-ws-root-{label}"));
        assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
        let hello = ord.work().join("hello.txt");
        fs::write(&hello, b"v1\n").unwrap();
        // Backdate past FAST_PATH_MARGIN_NS (2 s) so `save` records a fresh
        // entry and later scans have no freshness to gain in `wc-state`.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        fs::File::options()
            .write(true)
            .open(&hello)
            .unwrap()
            .set_modified(old)
            .unwrap();
        // Settle past FINGERPRINT_FAST_PATH_MARGIN_NS (1 ms) after the Unix ctime bump.
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

        let ws2_dir = ord.work().parent().unwrap().join(format!("ws2-{label}"));
        assert_ok(
            &ord.run_in_process([
                "workspace",
                "add",
                ws2_dir.to_str().unwrap(),
                "--name",
                "ws2",
            ]),
            "workspace add ws2",
        );
        assert!(ws2_dir.join("hello.txt").is_file());

        let ord_dir = ord.work().join(".ord");
        let root_file = ord_dir.join("workspaces").join("ws2").join("root");
        assert!(root_file.is_file(), "{label}: expected root file");

        match mode {
            CorruptionMode::InvalidUtf8 => {
                fs::write(&root_file, [0xff, 0xfe, 0x00]).unwrap();
            }
            CorruptionMode::Oversized => {
                fs::write(&root_file, vec![b'x'; 5000]).unwrap();
            }
            CorruptionMode::NonRegular => {
                fs::remove_file(&root_file).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(&ws2_dir, &root_file).unwrap();
                #[cfg(not(unix))]
                fs::create_dir(&root_file).unwrap();
            }
        }

        let before = snapshot_tree(&ord_dir);

        // 1. `ord doctor`, `ord doctor --strict`, and `ord doctor --json` fail and name the corrupt root path.
        let doc = ord.run_in_process(["doctor"]);
        assert_eq!(doc.status.code(), Some(1), "{label}: doctor must exit 1");
        let doc_stdout = String::from_utf8(doc.stdout).unwrap();
        assert!(
            contains_rel_path(&doc_stdout, "workspaces/ws2/root"),
            "{label}: doctor missing path: {doc_stdout}"
        );
        assert!(
            doc_stdout.contains("ord verify --repair"),
            "{label}: doctor missing repair hint: {doc_stdout}"
        );

        let doc_strict = ord.run_in_process(["doctor", "--strict"]);
        assert_eq!(
            doc_strict.status.code(),
            Some(1),
            "{label}: doctor --strict must exit 1"
        );

        let doc_json = ord.run_in_process(["doctor", "--json"]);
        assert_eq!(
            doc_json.status.code(),
            Some(1),
            "{label}: doctor --json must exit 1"
        );
        let doc_json_stdout = String::from_utf8(doc_json.stdout).unwrap();
        assert!(
            doc_json_stdout.contains("\"healthy\":false"),
            "{label}: doctor --json must report unhealthy: {doc_json_stdout}"
        );
        assert!(
            contains_rel_path(&doc_json_stdout, "workspaces/ws2/root"),
            "{label}: doctor --json missing path: {doc_json_stdout}"
        );

        // 2. Read-only `ord verify` (human & --json) fails, names the corrupt path, and prints tailored hints.
        let verify = ord.run_in_process(["verify"]);
        assert_eq!(verify.status.code(), Some(1), "{label}: verify must exit 1");
        let verify_stderr = String::from_utf8(verify.stderr).unwrap();
        assert!(
            contains_rel_path(&verify_stderr, "workspaces/ws2/root"),
            "{label}: verify missing path: {verify_stderr}"
        );
        assert!(
            verify_stderr.contains("ord workspace forget ws2"),
            "{label}: verify missing workspace forget hint: {verify_stderr}"
        );
        assert!(
            verify_stderr.contains("ord workspace remove --force ws2"),
            "{label}: verify missing workspace remove --force hint: {verify_stderr}"
        );

        let verify_json = ord.run_in_process(["verify", "--json"]);
        assert_eq!(
            verify_json.status.code(),
            Some(1),
            "{label}: verify --json must exit 1"
        );
        let verify_json_stderr = String::from_utf8(verify_json.stderr).unwrap();
        assert!(
            verify_json_stderr.contains("\"kind\":\"corrupt_local_metadata\""),
            "{label}: verify --json missing error kind: {verify_json_stderr}"
        );

        // 3. `ord workspace prune` and `--dry-run` surface the corrupt root instead of silently reporting clean.
        for prune_args in [
            &["workspace", "prune", "--dry-run"][..],
            &["workspace", "prune"][..],
        ] {
            let prune = ord.run_in_process(prune_args.iter().copied());
            assert_eq!(
                prune.status.code(),
                Some(1),
                "{label}: {prune_args:?} must fail on corrupt root"
            );
            let prune_stderr = String::from_utf8(prune.stderr).unwrap();
            assert!(
                contains_rel_path(&prune_stderr, "workspaces/ws2/root"),
                "{label}: {prune_args:?} missing path: {prune_stderr}"
            );
        }

        // 4. `ord verify --repair --dry-run` (human & --json) previews repair without mutating `.ord`.
        let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
        assert_ok(&dry, "verify --repair --dry-run");
        let dry_stdout = String::from_utf8(dry.stdout).unwrap();
        assert!(
            dry_stdout.contains(".ord/workspaces/ws2/root"),
            "{label}: dry-run missing root path: {dry_stdout}"
        );
        assert!(
            dry_stdout.contains("working directory"),
            "{label}: dry-run missing working directory warning: {dry_stdout}"
        );

        let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
        assert_ok(&dry_json, "verify --repair --dry-run --json");
        let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
        assert!(
            dry_json_stdout.contains("\"status\":\"repairable_local_metadata\""),
            "{label}: dry-run --json status mismatch: {dry_json_stdout}"
        );
        assert!(
            dry_json_stdout.contains(".ord/workspaces/ws2/root"),
            "{label}: dry-run --json missing root path: {dry_json_stdout}"
        );

        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{label}: read-only doctor/verify/prune/dry-run must not mutate .ord"
        );

        // 5. `ord verify --repair --yes` backs up `.ord`, removes corrupt root & empty dir,
        //    warns about on-disk working directory, preserves ws2 on disk, and passes trailing checks.
        let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
        assert_ok(&rep, "verify --repair --yes");
        let rep_stdout = String::from_utf8(rep.stdout).unwrap();
        let rep_stderr = String::from_utf8(rep.stderr).unwrap();
        assert!(
            rep_stdout.contains("backed up .ord to"),
            "{label}: missing backup message: {rep_stdout}"
        );
        assert!(
            rep_stdout.contains(".ord/workspaces/ws2/root"),
            "{label}: missing repaired root message: {rep_stdout}"
        );
        assert!(
            rep_stderr.contains("working directory"),
            "{label}: missing warning about on-disk working directory: {rep_stderr}"
        );
        assert!(
            fs::symlink_metadata(&root_file).is_err(),
            "{label}: corrupt root entry must be removed"
        );
        assert!(
            !ord_dir.join("workspaces").join("ws2").exists(),
            "{label}: empty .ord/workspaces/ws2 dir must be removed"
        );
        assert!(
            ws2_dir.join("hello.txt").is_file(),
            "{label}: on-disk working directory must not be deleted by verify --repair"
        );

        let has_root_backup = fs::read_dir(ord.work())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".ord-backup-"));
        assert!(
            !has_root_backup,
            "{label}: repair backup must not be created in working copy root"
        );
        let has_backup = fs::read_dir(ord_dir.join("backups"))
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("repair-"));
        assert!(
            has_backup,
            "{label}: expected timestamped .ord/backups/repair-* directory"
        );

        assert_ok(&ord.run_in_process(["verify"]), "verify after repair");
        let doc_after = ord.run_in_process(["doctor"]);
        assert_ok(&doc_after, "doctor after repair");
        let doc_after_stdout = String::from_utf8(doc_after.stdout).unwrap();
        assert!(
            !doc_after_stdout.contains("workspaces/ws2/root"),
            "{label}: doctor after repair should not report corrupt ws2 root: {doc_after_stdout}"
        );
    }
}

#[test]
fn workspace_remove_force_unblocks_corrupt_root_while_non_force_refuses() {
    let ord = OrdHarness::shared("corrupt-ws-root-remove-force");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ws2_dir = ord.work().parent().unwrap().join("ws2-remove");
    assert_ok(
        &ord.run_in_process([
            "workspace",
            "add",
            ws2_dir.to_str().unwrap(),
            "--name",
            "ws2",
        ]),
        "workspace add ws2",
    );
    let ws3_dir = ord.work().parent().unwrap().join("ws3-remove");
    assert_ok(
        &ord.run_in_process([
            "workspace",
            "add",
            ws3_dir.to_str().unwrap(),
            "--name",
            "ws3",
        ]),
        "workspace add ws3",
    );

    let ws2_root_file = ord.work().join(".ord/workspaces/ws2/root");
    let ws3_root_file = ord.work().join(".ord/workspaces/ws3/root");
    fs::write(&ws2_root_file, [0xff, 0xfe, 0x00]).unwrap();
    fs::write(&ws3_root_file, vec![b'z'; 5000]).unwrap();

    // Non-force `ord workspace remove ws2` refuses with CorruptLocalMetadata and tailored hint.
    let non_force = ord.run_in_process(["workspace", "remove", "ws2"]);
    assert_eq!(
        non_force.status.code(),
        Some(1),
        "workspace remove without --force must fail"
    );
    let non_force_stderr = String::from_utf8(non_force.stderr).unwrap();
    assert!(
        contains_rel_path(&non_force_stderr, "workspaces/ws2/root"),
        "{non_force_stderr}"
    );
    assert!(
        non_force_stderr.contains("ord workspace remove --force ws2"),
        "{non_force_stderr}"
    );
    assert!(
        non_force_stderr.contains("ord workspace forget ws2"),
        "{non_force_stderr}"
    );

    // `ord workspace remove --force ws2` succeeds, removes view entry & `.ord/workspaces/ws2`,
    // warns on stderr, and leaves `ws2_dir` on disk.
    let force_human = ord.run_in_process(["workspace", "remove", "--force", "ws2"]);
    assert_ok(&force_human, "workspace remove --force ws2");
    let force_stderr = String::from_utf8(force_human.stderr).unwrap();
    assert!(
        force_stderr.contains("not removed") || force_stderr.contains("manually"),
        "expected warning that working directory on disk was not removed: {force_stderr}"
    );
    assert!(!ord.work().join(".ord/workspaces/ws2").exists());
    assert!(ws2_dir.join("hello.txt").is_file());

    let list_after_ws2 = ord.run_in_process(["workspace", "list"]);
    assert_ok(&list_after_ws2, "workspace list");
    let list_stdout = String::from_utf8(list_after_ws2.stdout).unwrap();
    assert!(!list_stdout.contains("ws2"), "{list_stdout}");

    // `ord workspace remove --force ws3 --json` preserves valid JSON envelope.
    let force_json = ord.run_in_process(["workspace", "remove", "--force", "ws3", "--json"]);
    assert_ok(&force_json, "workspace remove --force ws3 --json");
    let force_json_stdout = String::from_utf8(force_json.stdout).unwrap();
    assert!(
        force_json_stdout.contains("\"schema\":\"ordinality.cli.v1\"")
            && force_json_stdout.contains("\"command\":\"workspace remove\"")
            && force_json_stdout.contains("\"name\":\"ws3\"")
            && force_json_stdout.contains("\"path\":null")
            && force_json_stdout.contains("\"removed_directory\":false"),
        "{force_json_stdout}"
    );
    assert!(!ord.work().join(".ord/workspaces/ws3").exists());
    assert!(ws3_dir.join("hello.txt").is_file());

    // After both corrupt workspaces are force-removed, verify & doctor pass cleanly.
    assert_ok(&ord.run_in_process(["verify"]), "verify after force-remove");
    assert_ok(
        &ord.run_in_process(["doctor", "--strict"]),
        "doctor --strict after force-remove",
    );
}
