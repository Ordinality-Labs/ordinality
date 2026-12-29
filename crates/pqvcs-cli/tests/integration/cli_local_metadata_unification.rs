//! Integration tests for unified local metadata validation across `ord doctor`,
//! `ord verify`, and `ord verify --repair`, plus non-circular hints for
//! unrepairable operation logs.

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

fn assert_ok(out: &std::process::Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn contains_rel_path(output: &str, rel: &str) -> bool {
    if output.contains(rel) {
        return true;
    }
    let mut normalized = String::with_capacity(output.len());
    let mut prev_backslash = false;
    for ch in output.chars() {
        if ch == '\\' {
            if !prev_backslash {
                normalized.push('/');
                prev_backslash = true;
            }
        } else {
            normalized.push(ch);
            prev_backslash = false;
        }
    }
    normalized.contains(rel)
}

#[test]
fn contains_rel_path_matches_windows_escaped_and_json_paths() {
    let win_path = PathBuf::from(r"C:\Users\runner\repo\.ord\git\export-pending");
    let err = pqvcs_cli_core::error::CliError::corrupt_local_metadata(
        win_path,
        "malformed export marker line",
    );
    let human_display = err.to_string();
    let human_diag = err.diagnostic().render_terminal();
    let json_envelope = pqvcs_cli_runtime::json::error("verify", &err);

    assert!(
        contains_rel_path(&human_display, "git/export-pending"),
        "human display: {human_display}"
    );
    assert!(
        contains_rel_path(&human_diag, "git/export-pending"),
        "human diagnostic: {human_diag}"
    );
    assert!(
        contains_rel_path(&json_envelope, "git/export-pending"),
        "json envelope: {json_envelope}"
    );
}

fn find_first_object_file(dir: &Path) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_first_object_file(&path) {
                return Some(found);
            }
        } else if path.is_file() {
            return Some(path);
        }
    }
    None
}

#[test]
fn corrupt_export_pending_marker_detected_and_repaired_in_colocated_repo() {
    let ord = OrdHarness::shared("corrupt-export-pending-colocated");
    assert_ok(&ord.run_in_process(["init", "--git"]), "init --git");
    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let marker = ord_dir.join("git").join("export-pending");
    fs::write(&marker, b"corrupt-marker-contents\n").unwrap();

    // 1. `ord doctor` (human & --json) exits 1, reports working_copy_cache error,
    //    points to `ord verify --repair` (not `ord git sync`), and never mutates `.ord`.
    let before = snapshot_tree(&ord_dir);
    let doc_human = ord.run_in_process(["doctor"]);
    assert_eq!(doc_human.status.code(), Some(1), "doctor must exit 1");
    assert!(doc_human.stderr.is_empty());
    let doc_stdout = String::from_utf8(doc_human.stdout).unwrap();
    assert!(doc_stdout.contains("working_copy_cache"), "{doc_stdout}");
    assert!(doc_stdout.contains("[error]"), "{doc_stdout}");
    assert!(doc_stdout.contains("export-pending"), "{doc_stdout}");
    assert!(doc_stdout.contains("ord verify --repair"), "{doc_stdout}");
    assert!(
        !doc_stdout.contains("next: run 'ord git sync'"),
        "corrupt export-pending must not recommend ord git sync: {doc_stdout}"
    );

    let doc_json = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(doc_json.status.code(), Some(1), "doctor --json must exit 1");
    assert!(doc_json.stderr.is_empty());
    let doc_json_stdout = String::from_utf8(doc_json.stdout).unwrap();
    assert!(
        doc_json_stdout.contains("\"healthy\":false"),
        "{doc_json_stdout}"
    );
    assert!(
        doc_json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"error\""),
        "{doc_json_stdout}"
    );
    assert!(
        doc_json_stdout.contains("\"recovery_command\":\"ord verify --repair\""),
        "{doc_json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 2. Read-only `ord verify` (human & --json) exits 1, names `.ord/git/export-pending`,
    //    hints `ord verify --repair`, and never mutates `.ord`.
    let verify_human = ord.run_in_process(["verify"]);
    assert_eq!(verify_human.status.code(), Some(1), "verify must exit 1");
    let verify_stderr = String::from_utf8(verify_human.stderr).unwrap();
    assert!(verify_stderr.contains("export-pending"), "{verify_stderr}");
    assert!(
        verify_stderr.contains("ord verify --repair"),
        "{verify_stderr}"
    );

    let verify_json = ord.run_in_process(["verify", "--json"]);
    assert_eq!(
        verify_json.status.code(),
        Some(1),
        "verify --json must exit 1"
    );
    let verify_json_stderr = String::from_utf8(verify_json.stderr).unwrap();
    assert!(
        verify_json_stderr.contains("\"schema\":\"ordinality.cli.v1\""),
        "{verify_json_stderr}"
    );
    assert!(
        verify_json_stderr.contains("\"kind\":\"corrupt_local_metadata\""),
        "{verify_json_stderr}"
    );
    assert!(
        verify_json_stderr.contains("export-pending"),
        "{verify_json_stderr}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "verify must not mutate .ord"
    );

    // 3. `ord verify --repair --dry-run` (human & --json) reports `.ord/git/export-pending`,
    //    warns to run `ord git sync`, and never mutates `.ord`.
    let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry, "verify --repair --dry-run");
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(
        dry_stdout.contains(".ord/git/export-pending"),
        "{dry_stdout}"
    );
    assert!(dry_stdout.contains("ord git sync"), "{dry_stdout}");

    let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
    assert_ok(&dry_json, "verify --repair --dry-run --json");
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_stdout.contains("\"status\":\"repairable_local_metadata\""),
        "{dry_json_stdout}"
    );
    assert!(
        dry_json_stdout.contains(".ord/git/export-pending"),
        "{dry_json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "verify --repair --dry-run must not mutate .ord"
    );

    // 4. `ord verify --repair --yes` backs up `.ord`, removes the corrupt marker,
    //    warns to run `ord git sync`, and restores `ord status`, `ord git sync`, `ord verify`, and `ord doctor`.
    let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&rep, "verify --repair --yes");
    let rep_stdout = String::from_utf8(rep.stdout).unwrap();
    let rep_stderr = String::from_utf8(rep.stderr).unwrap();
    assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
    assert!(
        rep_stdout.contains(".ord/git/export-pending"),
        "{rep_stdout}"
    );
    assert!(
        rep_stderr.contains("ord git sync"),
        "expected warning to run ord git sync on stderr, got: {rep_stderr}"
    );
    assert!(!marker.exists(), "corrupt export-pending must be removed");
    let has_root_backup = fs::read_dir(ord.work())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".ord-backup-"));
    assert!(
        !has_root_backup,
        "repair backup must not be created in working copy root"
    );
    let has_backup = fs::read_dir(ord_dir.join("backups"))
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("repair-"));
    assert!(
        has_backup,
        "expected timestamped .ord/backups/repair-* directory"
    );

    assert_ok(&ord.run_in_process(["status"]), "status after repair");
    assert_ok(
        &ord.run_in_process(["git", "sync"]),
        "git sync after repair",
    );
    assert_ok(&ord.run_in_process(["verify"]), "verify after repair");
    assert_ok(&ord.run_in_process(["doctor"]), "doctor after repair");
}

#[test]
fn valid_export_pending_triggers_doctor_git_sync_and_passes_verify() {
    let ord = OrdHarness::shared("valid-export-pending-marker");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    fs::create_dir_all(ord_dir.join("git")).unwrap();
    let marker = ord_dir.join("git").join("export-pending");
    let valid_id = "sha384:000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    fs::write(&marker, format!("sync = {valid_id}\nfrom = none\n")).unwrap();

    // `ord doctor` exits 0 (non-strict) and emits `interrupted_git_export` with `ord git sync`.
    let doc_human = ord.run_in_process(["doctor"]);
    assert_ok(&doc_human, "doctor with valid export-pending");
    let doc_stdout = String::from_utf8(doc_human.stdout).unwrap();
    assert!(doc_stdout.contains("ord git sync"), "{doc_stdout}");

    let doc_json = ord.run_in_process(["doctor", "--json"]);
    assert_ok(&doc_json, "doctor --json with valid export-pending");
    let doc_json_stdout = String::from_utf8(doc_json.stdout).unwrap();
    assert!(
        doc_json_stdout.contains("\"class\":\"interrupted_git_export\""),
        "{doc_json_stdout}"
    );
    assert!(
        doc_json_stdout.contains("\"recovery_command\":\"ord git sync\""),
        "{doc_json_stdout}"
    );

    // Read-only `ord verify` (human & --json) passes because the marker is valid, not corrupt.
    assert_ok(
        &ord.run_in_process(["verify"]),
        "verify with valid export-pending",
    );
    assert_ok(
        &ord.run_in_process(["verify", "--json"]),
        "verify --json with valid export-pending",
    );
}

#[test]
fn doctor_verify_and_repair_dry_run_agree_on_every_corrupt_local_metadata_file() {
    let ord = OrdHarness::shared("unified-local-metadata-agreement");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    for i in 0..40 {
        fs::write(
            ord.work().join(format!("f_{i:02}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");
    fs::write(ord.work().join("f_00.txt"), b"v2\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "v2"]), "save v2");

    let ord_dir = ord.work().join(".ord");
    let journal_path = ord_dir.join("wc-state.journal");
    assert!(journal_path.exists());
    let orig_journal = fs::read(&journal_path).unwrap();

    // Truncated `.ord/wc-state.journal` tail -> read-only `ord verify` exits 0 and warns.
    fs::write(&journal_path, &orig_journal[..orig_journal.len() - 5]).unwrap();
    let before = snapshot_tree(&ord_dir);
    let verify_torn = ord.run_in_process(["verify"]);
    assert_ok(&verify_torn, "verify on truncated journal tail");
    let torn_stderr = String::from_utf8(verify_torn.stderr).unwrap();
    assert!(
        torn_stderr.contains("wc-state.journal"),
        "expected truncated journal warning on stderr: {torn_stderr}"
    );
    let verify_torn_json = ord.run_in_process(["verify", "--json"]);
    assert_ok(&verify_torn_json, "verify --json on truncated journal tail");
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "verify must not mutate .ord on truncated journal"
    );
    fs::write(&journal_path, &orig_journal).unwrap();

    // Every corrupt local metadata file must be reported consistently by `doctor`, `verify`,
    // and `verify --repair --dry-run` in both human and `--json` modes without mutating `.ord`.
    let cases: &[(&str, &[u8])] = &[
        ("wc-rev", b"not-a-valid-rev\n"),
        ("checkout-pending", b""),
        ("head", b"corrupt-head\n"),
        ("bisect-state.json", b"{truncated"),
        ("rebase-state", b"schema=pqvcs/rebase-state/v99\n"),
        ("wc-state", b"corrupt-wc-state"),
        ("git/export-pending", b"corrupt-export-marker\n"),
    ];

    for (rel, bad_bytes) in cases {
        let target = ord_dir.join(rel);
        let original = fs::read(&target).ok();
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, bad_bytes).unwrap();
        let before = snapshot_tree(&ord_dir);

        // 1. `ord doctor` and `ord doctor --json` exit 1 and name the damaged file.
        let doc = ord.run_in_process(["doctor"]);
        assert_eq!(doc.status.code(), Some(1), "{rel}: doctor must exit 1");
        let doc_stdout = String::from_utf8(doc.stdout).unwrap();
        assert!(
            contains_rel_path(&doc_stdout, rel),
            "{rel}: doctor stdout: {doc_stdout}"
        );

        let doc_json = ord.run_in_process(["doctor", "--json"]);
        assert_eq!(
            doc_json.status.code(),
            Some(1),
            "{rel}: doctor --json must exit 1"
        );
        let doc_json_stdout = String::from_utf8(doc_json.stdout).unwrap();
        assert!(
            doc_json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"error\""),
            "{rel}: doctor --json: {doc_json_stdout}"
        );
        assert!(
            contains_rel_path(&doc_json_stdout, rel),
            "{rel}: doctor --json missing file name: {doc_json_stdout}"
        );

        // 2. `ord verify` and `ord verify --json` exit 1, name the damaged file,
        //    and point to `ord verify --repair`.
        let ver = ord.run_in_process(["verify"]);
        assert_eq!(ver.status.code(), Some(1), "{rel}: verify must exit 1");
        let ver_stderr = String::from_utf8(ver.stderr).unwrap();
        assert!(
            contains_rel_path(&ver_stderr, rel),
            "{rel}: verify stderr: {ver_stderr}"
        );
        assert!(
            ver_stderr.contains("ord verify --repair"),
            "{rel}: verify stderr missing repair hint: {ver_stderr}"
        );

        let ver_json = ord.run_in_process(["verify", "--json"]);
        assert_eq!(
            ver_json.status.code(),
            Some(1),
            "{rel}: verify --json must exit 1"
        );
        let ver_json_stderr = String::from_utf8(ver_json.stderr).unwrap();
        assert!(
            ver_json_stderr.contains("\"kind\":\"corrupt_local_metadata\""),
            "{rel}: verify --json: {ver_json_stderr}"
        );
        assert!(
            contains_rel_path(&ver_json_stderr, rel),
            "{rel}: verify --json missing file name: {ver_json_stderr}"
        );

        // 3. `ord verify --repair --dry-run` (human & --json) reports the same damaged file.
        let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
        assert_ok(&dry, &format!("{rel}: verify --repair --dry-run"));
        let dry_stdout = String::from_utf8(dry.stdout).unwrap();
        assert!(
            contains_rel_path(&dry_stdout, rel),
            "{rel}: dry-run stdout: {dry_stdout}"
        );

        let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
        assert_ok(
            &dry_json,
            &format!("{rel}: verify --repair --dry-run --json"),
        );
        let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
        assert!(
            dry_json_stdout.contains("\"status\":\"repairable_local_metadata\""),
            "{rel}: dry-run --json: {dry_json_stdout}"
        );
        assert!(
            contains_rel_path(&dry_json_stdout, rel),
            "{rel}: dry-run --json missing file name: {dry_json_stdout}"
        );

        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{rel}: read-only commands must not mutate .ord"
        );

        // Restore original file state before next case.
        match original {
            Some(bytes) => fs::write(&target, bytes).unwrap(),
            None => fs::remove_file(&target).unwrap(),
        }
    }
}

#[test]
fn unrepairable_verify_repair_and_dry_run_omit_circular_dry_run_hint() {
    let ord = OrdHarness::shared("unrepairable-oplog-non-circular-hint");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"data\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "add a"]), "save a");

    // Delete a reachable object so safe oplog prefix salvage is impossible.
    let obj = find_first_object_file(&ord.work().join(".ord/objects")).unwrap();
    fs::remove_file(&obj).unwrap();
    let ord_dir = ord.work().join(".ord");
    let before = snapshot_tree(&ord_dir);

    for (label, args) in [
        ("dry-run human", &["verify", "--repair", "--dry-run"][..]),
        (
            "dry-run json",
            &["verify", "--repair", "--dry-run", "--json"][..],
        ),
        ("yes human", &["verify", "--repair", "--yes"][..]),
        ("yes json", &["verify", "--repair", "--yes", "--json"][..]),
    ] {
        let out = ord.run_in_process(args.iter().copied());
        assert_eq!(out.status.code(), Some(1), "{label}: must exit 1");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("cannot safely repair"), "{label}: {stderr}");
        assert!(stderr.contains("keep .ord intact"), "{label}: {stderr}");
        assert!(stderr.contains("ord bugreport"), "{label}: {stderr}");
        assert!(
            !stderr.contains("ord verify --repair --dry-run"),
            "{label}: unrepairable run must not repeat dry-run hint: {stderr}"
        );
        if args.contains(&"--json") {
            assert!(
                stderr.contains("\"schema\":\"ordinality.cli.v1\""),
                "{label}: {stderr}"
            );
            assert!(
                stderr.contains("\"kind\":\"verification_failed\""),
                "{label}: {stderr}"
            );
        }
        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{label}: unrepairable run must not mutate .ord"
        );
    }
}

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
