//! Integration tests for torn `.ord/wc-state.journal` recovery, read-only
//! `ord doctor` diagnostics on corrupt local working-copy metadata, and
//! `ord verify --repair` local metadata repair.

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

#[test]
fn doctor_handles_torn_journal_and_corrupt_local_metadata_without_mutating_ord() {
    let ord = OrdHarness::shared("doctor-corrupt-local-metadata");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    for i in 0..40 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    assert_ok(
        &ord.run_in_process(["save", "-m", "initial"]),
        "save initial",
    );

    // Trigger an incremental journal append by modifying one file and saving.
    fs::write(ord.work().join("file_00.txt"), b"updated v2\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "v2"]), "save v2");

    let ord_dir = ord.work().join(".ord");
    let state_path = ord_dir.join("wc-state");
    let journal_path = ord_dir.join("wc-state.journal");
    let wc_rev_path = ord_dir.join("wc-rev");
    let checkout_marker_path = ord_dir.join("checkout-pending");

    assert!(
        journal_path.exists(),
        "expected incremental .ord/wc-state.journal to exist after small save"
    );
    let orig_state = fs::read(&state_path).unwrap();
    let orig_journal = fs::read(&journal_path).unwrap();
    let orig_wc_rev = fs::read(&wc_rev_path).unwrap();

    // 1. Truncated `.ord/wc-state.journal` tail -> doctor exits 0, warns, never mutates `.ord`.
    fs::write(&journal_path, &orig_journal[..orig_journal.len() - 5]).unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run_in_process(["doctor"]);
    assert_ok(&human, "doctor on torn journal");
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains("working_copy_cache"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("[warn]"), "{human_stdout}");
    assert!(human_stdout.contains("preferences"), "{human_stdout}");
    assert!(human_stdout.contains("git"), "{human_stdout}");

    let json_out = ord.run_in_process(["doctor", "--json"]);
    assert_ok(&json_out, "doctor --json on torn journal");
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(
        json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"warn\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 2. Corrupt `.ord/wc-state` -> doctor exits 1 with empty stderr, reports error check, continues all checks.
    fs::write(&state_path, b"corrupt-wc-state").unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run_in_process(["doctor"]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "expected exit 1 on corrupt wc-state"
    );
    assert!(
        human.stderr.is_empty(),
        "expected empty stderr on doctor exit 1, got: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(human_stdout.contains("doctor: unhealthy"), "{human_stdout}");
    assert!(
        human_stdout.contains("working_copy_cache"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("[error]"), "{human_stdout}");
    assert!(
        human_stdout.contains("ord verify --repair"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("preferences"), "{human_stdout}");
    assert!(human_stdout.contains("git"), "{human_stdout}");

    let json_out = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with corrupt wc-state"
    );
    assert!(json_out.stderr.is_empty());
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"error\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 3. Corrupt `.ord/wc-rev` -> doctor exits 1 with empty stderr, reports error check, never mutates `.ord`.
    fs::write(&state_path, &orig_state).unwrap();
    fs::write(&journal_path, &orig_journal).unwrap();
    fs::write(&wc_rev_path, b"not-a-valid-rev\n").unwrap();
    let before = snapshot_tree(&ord_dir);
    let json_out = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with corrupt wc-rev"
    );
    assert!(json_out.stderr.is_empty());
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"name\":\"working_copy_cache\",\"status\":\"error\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );

    // 4. Empty `.ord/checkout-pending` -> doctor exits 1 with empty stderr, recommends `ord verify --repair`.
    fs::write(&wc_rev_path, &orig_wc_rev).unwrap();
    fs::write(&checkout_marker_path, b"").unwrap();
    let before = snapshot_tree(&ord_dir);
    let human = ord.run_in_process(["doctor"]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "expected exit 1 on empty checkout-pending"
    );
    assert!(human.stderr.is_empty());
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        human_stdout.contains("ord verify --repair"),
        "{human_stdout}"
    );
    assert!(
        !human_stdout.contains("next: run 'ord status'"),
        "corrupt checkout-pending must not recommend ord status: {human_stdout}"
    );
    let json_out = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "expected exit 1 on doctor --json with empty checkout-pending"
    );
    assert!(json_out.stderr.is_empty());
    let json_stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(json_stdout.contains("\"healthy\":false"), "{json_stdout}");
    assert!(
        json_stdout.contains("\"recovery_command\":\"ord verify --repair\""),
        "{json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "doctor must not mutate .ord"
    );
}

#[test]
fn status_and_save_recover_automatically_from_truncated_journal_and_compact() {
    let ord = OrdHarness::shared("torn-journal-auto-recover");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    for i in 0..40 {
        fs::write(
            ord.work().join(format!("file_{i:02}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    assert_ok(
        &ord.run_in_process(["save", "-m", "initial"]),
        "save initial",
    );
    fs::write(ord.work().join("file_00.txt"), b"v2\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "v2"]), "save v2");

    let journal_path = ord.work().join(".ord").join("wc-state.journal");
    assert!(journal_path.exists());
    let orig_journal = fs::read(&journal_path).unwrap();
    fs::write(&journal_path, &orig_journal[..orig_journal.len() - 5]).unwrap();

    // `ord status` recovers automatically without failing and compacts the torn journal.
    assert_ok(
        &ord.run_in_process(["status"]),
        "status on truncated journal",
    );
    assert!(
        !journal_path.exists(),
        "write-locked status after torn journal must compact and remove .ord/wc-state.journal"
    );

    // Create a fresh journal via a small save, truncate it, and verify `ord save` directly compacts it.
    fs::write(ord.work().join("file_01.txt"), b"v3\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "v3"]), "save v3");
    assert!(journal_path.exists());
    let orig_journal2 = fs::read(&journal_path).unwrap();
    fs::write(&journal_path, &orig_journal2[..orig_journal2.len() - 5]).unwrap();

    fs::write(ord.work().join("file_02.txt"), b"v4 after crash\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "v4"]),
        "save after truncated journal",
    );
    assert!(
        !journal_path.exists(),
        "save after torn journal must compact and remove .ord/wc-state.journal"
    );
    assert_ok(&ord.run_in_process(["status"]), "status after compaction");
    let doctor_json = ord.run_in_process(["doctor", "--json"]);
    assert_ok(&doctor_json, "doctor after compaction");
    let stdout = String::from_utf8(doctor_json.stdout).unwrap();
    assert!(stdout.contains("\"healthy\":true"), "{stdout}");
}

#[test]
fn verify_repair_dry_run_and_yes_repair_corrupt_local_metadata() {
    let ord = OrdHarness::shared("verify-repair-local-metadata");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"v1\n").unwrap();
    fs::write(ord.work().join("unchanged.txt"), b"keep\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "initial"]),
        "save initial",
    );

    // Leave an unsaved edit on disk to ensure repair preserves unsaved work accurately.
    fs::write(ord.work().join("tracked.txt"), b"v2 unsaved\n").unwrap();

    let ord_dir = ord.work().join(".ord");
    fs::write(ord_dir.join("wc-state"), b"corrupt-base").unwrap();
    fs::write(ord_dir.join("wc-rev"), b"not-a-rev\n").unwrap();
    fs::write(ord_dir.join("checkout-pending"), b"").unwrap();

    // Everyday commands fail closed with actionable doctor / verify --repair hint.
    let status_err = ord.run_in_process(["status"]);
    assert_eq!(status_err.status.code(), Some(1));
    let stderr = String::from_utf8(status_err.stderr).unwrap();
    assert!(stderr.contains("ord doctor"), "{stderr}");
    assert!(stderr.contains("ord verify --repair"), "{stderr}");

    // `--dry-run` reports damaged local metadata without mutating `.ord`.
    let before = snapshot_tree(&ord_dir);
    let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry, "verify --repair --dry-run");
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_stdout.contains(".ord/wc-state"), "{dry_stdout}");
    assert!(dry_stdout.contains(".ord/wc-rev"), "{dry_stdout}");
    assert!(dry_stdout.contains(".ord/checkout-pending"), "{dry_stdout}");
    assert!(dry_stdout.contains("warning:"), "{dry_stdout}");
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "dry-run must not mutate .ord"
    );

    let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
    assert_ok(&dry_json, "verify --repair --dry-run --json");
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_stdout.contains("\"status\":\"repairable_local_metadata\""),
        "{dry_json_stdout}"
    );
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "dry-run --json must not mutate .ord"
    );

    // `--yes` backs up `.ord`, repairs all three files, and leaves the repo healthy.
    let repaired = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&repaired, "verify --repair --yes");
    let rep_stdout = String::from_utf8(repaired.stdout).unwrap();
    let rep_stderr = String::from_utf8(repaired.stderr).unwrap();
    assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/wc-rev"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/checkout-pending"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/wc-state"), "{rep_stdout}");
    assert!(
        rep_stderr.contains("rebuilding .ord/wc-state from scratch"),
        "expected rebuild warning on stderr, got: {rep_stderr}"
    );
    assert!(rep_stdout.contains(".ord/backups/"), "{rep_stdout}");
    assert!(!ord_dir.join("checkout-pending").exists());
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

    // Subsequent `ord status`, `ord save`, and `ord doctor` all succeed.
    let status_after = ord.run_in_process(["status"]);
    assert_ok(&status_after, "status after repair");
    let status_stdout = String::from_utf8(status_after.stdout).unwrap();
    assert!(status_stdout.contains("tracked.txt"), "{status_stdout}");

    assert_ok(
        &ord.run_in_process(["save", "-m", "after repair"]),
        "save after repair",
    );
    let doctor_after = ord.run_in_process(["doctor", "--json"]);
    assert_ok(&doctor_after, "doctor after repair");
    let doctor_stdout = String::from_utf8(doctor_after.stdout).unwrap();
    assert!(
        doctor_stdout.contains("\"healthy\":true"),
        "{doctor_stdout}"
    );
}

#[test]
fn corrupt_head_recovery_via_branch_list_doctor_and_verify_repair() {
    let ord = OrdHarness::shared("corrupt-head-recovery");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");
    assert_ok(
        &ord.run_in_process(["branch", "create", "feat"]),
        "create feat branch",
    );

    let ord_dir = ord.work().join(".ord");
    let head_path = ord_dir.join("head");

    let cases: &[(&str, Option<Vec<u8>>)] = &[
        ("invalid text", Some(b"broken-head\n".to_vec())),
        ("empty", Some(Vec::new())),
        ("oversized", Some(vec![b'x'; 32 * 1024 + 1])),
        ("directory", None),
    ];

    for (label, content) in cases {
        if head_path.is_dir() {
            fs::remove_dir_all(&head_path).unwrap();
        } else if head_path.exists() {
            fs::remove_file(&head_path).unwrap();
        }
        match content {
            Some(bytes) => fs::write(&head_path, bytes).unwrap(),
            None => fs::create_dir(&head_path).unwrap(),
        }

        // `ord save` exits non-zero with CorruptLocalMetadata hint pointing to doctor & verify --repair.
        fs::write(ord.work().join("a.txt"), format!("edit {label}\n")).unwrap();
        let save_out = ord.run_in_process(["save", "-m", "blocked"]);
        assert_eq!(save_out.status.code(), Some(1), "{label}: save must fail");
        let save_err = String::from_utf8(save_out.stderr).unwrap();
        assert!(
            save_err.contains("corrupt local metadata"),
            "{label}: {save_err}"
        );
        assert!(save_err.contains("ord doctor"), "{label}: {save_err}");
        assert!(
            save_err.contains("ord verify --repair"),
            "{label}: {save_err}"
        );

        // `ord branch list` warns instead of crashing and displays existing branches without `* `.
        let branch_out = ord.run_in_process(["branch", "list"]);
        assert_ok(&branch_out, &format!("branch list ({label})"));
        let branch_stdout = String::from_utf8(branch_out.stdout).unwrap();
        let branch_stderr = String::from_utf8(branch_out.stderr).unwrap();
        assert!(branch_stdout.contains("main"), "{label}: {branch_stdout}");
        assert!(branch_stdout.contains("feat"), "{label}: {branch_stdout}");
        assert!(
            !branch_stdout.contains("* "),
            "{label}: expected no active marker: {branch_stdout}"
        );
        assert!(
            branch_stderr.contains("corrupt local metadata")
                && branch_stderr.contains("ord verify --repair"),
            "{label}: expected warning on stderr: {branch_stderr}"
        );

        // `ord doctor --strict` exits 1 and never mutates `.ord/`.
        let before = snapshot_tree(&ord_dir);
        let doc_out = ord.run_in_process(["doctor", "--strict"]);
        assert_eq!(
            doc_out.status.code(),
            Some(1),
            "{label}: doctor --strict must exit 1"
        );
        let doc_stdout = String::from_utf8(doc_out.stdout).unwrap();
        assert!(doc_stdout.contains(".ord/head"), "{label}: {doc_stdout}");
        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{label}: doctor must remain read-only"
        );
    }

    // Dry-run reports `.ord/head` (currently a directory) without mutating `.ord/`.
    let before = snapshot_tree(&ord_dir);
    let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry, "verify --repair --dry-run on corrupt head");
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_stdout.contains(".ord/head"), "{dry_stdout}");
    assert!(dry_stdout.contains("warning:"), "{dry_stdout}");
    assert_eq!(before, snapshot_tree(&ord_dir));

    let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
    assert_ok(
        &dry_json,
        "verify --repair --dry-run --json on corrupt head",
    );
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_stdout.contains("\"status\":\"repairable_local_metadata\""),
        "{dry_json_stdout}"
    );
    assert!(dry_json_stdout.contains(".ord/head"), "{dry_json_stdout}");
    assert_eq!(before, snapshot_tree(&ord_dir));

    // `--yes` backs up `.ord/`, rebuilds `.ord/head`, warns about transition history, and unblocks writes.
    let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&rep, "verify --repair --yes on corrupt head");
    let rep_stdout = String::from_utf8(rep.stdout).unwrap();
    let rep_stderr = String::from_utf8(rep.stderr).unwrap();
    assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/head"), "{rep_stdout}");
    assert!(
        rep_stderr.contains("transition history"),
        "expected history warning on stderr: {rep_stderr}"
    );
    assert!(head_path.is_file());

    assert_ok(
        &ord.run_in_process(["save", "-m", "after head repair"]),
        "save after head repair",
    );
    assert_ok(
        &ord.run_in_process(["branch", "list"]),
        "branch list after head repair",
    );
    assert_ok(
        &ord.run_in_process(["doctor", "--strict"]),
        "doctor --strict after head repair",
    );
}

#[test]
fn corrupt_bisect_state_recovery_via_doctor_verify_repair_and_force_reset() {
    let ord = OrdHarness::shared("corrupt-bisect-state-recovery");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let bisect_path = ord_dir.join("bisect-state.json");
    let head_path = ord_dir.join("head");

    let cases: &[(&str, Option<Vec<u8>>)] = &[
        (
            "truncated json",
            Some(b"{\"schema\":\"pqvcs/bisect".to_vec()),
        ),
        ("invalid json", Some(b"not json at all".to_vec())),
        ("non-utf8", Some(vec![0xff, 0xfe, 0x00, 0x01])),
        ("oversized", Some(vec![b' '; 4 * 1024 * 1024 + 1])),
        ("directory", None),
    ];

    for (label, content) in cases {
        if bisect_path.is_dir() {
            fs::remove_dir_all(&bisect_path).unwrap();
        } else if bisect_path.exists() {
            fs::remove_file(&bisect_path).unwrap();
        }
        match content {
            Some(bytes) => fs::write(&bisect_path, bytes).unwrap(),
            None => fs::create_dir(&bisect_path).unwrap(),
        }

        // `ord save` emits CorruptLocalMetadata with working hints (not bare `ord bisect reset`).
        fs::write(ord.work().join("a.txt"), format!("edit {label}\n")).unwrap();
        let save_out = ord.run_in_process(["save", "-m", "blocked"]);
        assert_eq!(save_out.status.code(), Some(1), "{label}: save must fail");
        let save_err = String::from_utf8(save_out.stderr).unwrap();
        assert!(
            save_err.contains("corrupt local metadata"),
            "{label}: {save_err}"
        );
        assert!(save_err.contains("ord doctor"), "{label}: {save_err}");
        assert!(
            save_err.contains("ord verify --repair"),
            "{label}: {save_err}"
        );
        assert!(
            save_err.contains("ord bisect reset --force"),
            "{label}: {save_err}"
        );

        // `ord doctor --strict` exits 1 and does not mutate `.ord/`.
        let before = snapshot_tree(&ord_dir);
        let doc_out = ord.run_in_process(["doctor", "--strict"]);
        assert_eq!(
            doc_out.status.code(),
            Some(1),
            "{label}: doctor --strict must exit 1"
        );
        let doc_stdout = String::from_utf8(doc_out.stdout).unwrap();
        assert!(
            doc_stdout.contains("bisect-state.json"),
            "{label}: {doc_stdout}"
        );
        assert_eq!(
            before,
            snapshot_tree(&ord_dir),
            "{label}: doctor must remain read-only"
        );
    }

    // `ord bisect reset --force` removes an oversized or unreadable bisect-state.json directly.
    fs::remove_dir_all(&bisect_path).unwrap();
    fs::write(&bisect_path, vec![b' '; 4 * 1024 * 1024 + 1]).unwrap();
    let force_reset = ord.run_in_process(["bisect", "reset", "--force"]);
    assert_ok(&force_reset, "bisect reset --force on oversized state");
    let reset_stderr = String::from_utf8(force_reset.stderr).unwrap();
    assert!(
        reset_stderr.contains("working copy was left unchanged"),
        "expected warning on stderr: {reset_stderr}"
    );
    assert!(!bisect_path.exists());
    assert_ok(
        &ord.run_in_process(["save", "-m", "unblocked by force reset"]),
        "save after bisect reset --force",
    );

    // Combined repair of both corrupt `.ord/head` and corrupt `.ord/bisect-state.json`.
    fs::write(&head_path, b"corrupt-head\n").unwrap();
    fs::write(&bisect_path, b"{truncated").unwrap();

    let before = snapshot_tree(&ord_dir);
    let dry = ord.run_in_process(["verify", "--repair", "--dry-run"]);
    assert_ok(&dry, "verify --repair --dry-run combined");
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_stdout.contains(".ord/head"), "{dry_stdout}");
    assert!(
        dry_stdout.contains(".ord/bisect-state.json"),
        "{dry_stdout}"
    );
    assert_eq!(before, snapshot_tree(&ord_dir));

    let dry_json = ord.run_in_process(["verify", "--repair", "--dry-run", "--json"]);
    assert_ok(&dry_json, "verify --repair --dry-run --json combined");
    let dry_json_stdout = String::from_utf8(dry_json.stdout).unwrap();
    assert!(dry_json_stdout.contains(".ord/head"), "{dry_json_stdout}");
    assert!(
        dry_json_stdout.contains(".ord/bisect-state.json"),
        "{dry_json_stdout}"
    );
    assert_eq!(before, snapshot_tree(&ord_dir));

    let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&rep, "verify --repair --yes combined");
    let rep_stdout = String::from_utf8(rep.stdout).unwrap();
    let rep_stderr = String::from_utf8(rep.stderr).unwrap();
    assert!(rep_stdout.contains("backed up .ord to"), "{rep_stdout}");
    assert!(rep_stdout.contains(".ord/head"), "{rep_stdout}");
    assert!(
        rep_stdout.contains(".ord/bisect-state.json"),
        "{rep_stdout}"
    );
    assert!(
        rep_stderr.contains("ord status"),
        "expected working-copy inspection warning: {rep_stderr}"
    );
    assert!(!bisect_path.exists());

    fs::write(ord.work().join("a.txt"), b"v-final\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "after combined repair"]),
        "save after combined repair",
    );
    assert_ok(
        &ord.run_in_process(["branch", "list"]),
        "branch list after combined repair",
    );
    assert_ok(
        &ord.run_in_process(["bisect", "status"]),
        "bisect status after combined repair",
    );
    assert_ok(
        &ord.run_in_process(["doctor", "--strict"]),
        "doctor --strict after combined repair",
    );
}

fn list_repair_backups(ord_dir: &Path) -> Vec<PathBuf> {
    let backups_dir = ord_dir.join("backups");
    if !backups_dir.exists() {
        return Vec::new();
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(&backups_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repair-"))
        })
        .collect();
    dirs.sort();
    dirs
}

fn extract_json_string_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing JSON key {key} in {json}"))
        + needle.len();
    let mut out = String::new();
    let mut chars = json[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return out,
            '\\' => {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            other => out.push(other),
        }
    }
    panic!("unterminated JSON string for {key} in {json}");
}

#[test]
fn verify_repair_backups_in_dot_ord_keep_primary_status_clean_and_do_not_nest() {
    let ord = OrdHarness::shared("repair-backups-primary-clean");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("tracked.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    let objects_before = snapshot_tree(&ord_dir.join("objects")).len();

    let corrupt_v1 = b"corrupt-wc-state-v1";
    fs::write(ord_dir.join("wc-state"), corrupt_v1).unwrap();

    let rep1 = ord.run_in_process(["verify", "--repair", "--yes", "--json"]);
    assert_ok(&rep1, "first verify --repair --yes --json");
    let rep1_stdout = String::from_utf8(rep1.stdout).unwrap();
    let backup1 = PathBuf::from(extract_json_string_field(&rep1_stdout, "backup_path"));
    assert!(
        backup1.starts_with(ord_dir.join("backups")),
        "expected backup inside .ord/backups/, got: {}",
        backup1.display()
    );
    assert_eq!(fs::read(backup1.join("wc-state")).unwrap(), corrupt_v1);
    assert!(!backup1.join("lock").exists());
    assert!(!backup1.join("backups").exists());

    // `ord status` must show zero added files and zero unexpected objects.
    let status = ord.run_in_process(["status", "--json"]);
    assert_ok(&status, "status --json after repair");
    let status_stdout = String::from_utf8(status.stdout).unwrap();
    assert!(
        status_stdout.contains("\"changes\":[]"),
        "expected clean working copy after repair, got: {status_stdout}"
    );
    let objects_after = snapshot_tree(&ord_dir.join("objects")).len();
    assert_eq!(
        objects_after, objects_before,
        "ord status must not snapshot backup files into .ord/objects"
    );

    // Second repair in a row must not nest the first backup inside the second.
    let corrupt_v2 = b"corrupt-wc-state-v2";
    fs::write(ord_dir.join("wc-state"), corrupt_v2).unwrap();
    let rep2 = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&rep2, "second verify --repair --yes");
    let rep2_stdout = String::from_utf8(rep2.stdout).unwrap();
    assert!(
        rep2_stdout.contains("note: backup is stored inside .ord/backups/"),
        "expected .ord/backups/ note in repair output: {rep2_stdout}"
    );

    let backups = list_repair_backups(&ord_dir);
    assert_eq!(backups.len(), 2, "expected 2 repair backups: {backups:?}");
    for b in &backups {
        assert!(
            !b.join("backups").exists(),
            "backup {} must not contain nested backups/ dir",
            b.display()
        );
    }
}

#[test]
fn verify_repair_linked_workspace_targets_workspace_dir_and_shared_subdirs() {
    let ord = OrdHarness::shared("repair-backups-linked-ws");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ws2 = ord.work().parent().unwrap().join("ws2");
    assert_ok(
        &ord.run_in_process(["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"]),
        "workspace add ws2",
    );
    let ws2_arg = ws2.to_str().unwrap();
    let ws2_ord = ws2.join(".ord");
    let primary_ord = ord.work().join(".ord");

    // 1. Workspace-local repair in linked workspace backs up `ws2/.ord` (including
    //    `workspace` pointer and corrupt `wc-state`) into `ws2/.ord/backups/repair-*`.
    let corrupt_wc_state = b"linked-corrupt-wc-state";
    fs::write(ws2_ord.join("wc-state"), corrupt_wc_state).unwrap();

    let rep_local = ord.run_in_process(["-C", ws2_arg, "verify", "--repair", "--yes", "--json"]);
    assert_ok(&rep_local, "linked workspace local repair");
    let rep_local_stdout = String::from_utf8(rep_local.stdout).unwrap();
    let local_backup = PathBuf::from(extract_json_string_field(&rep_local_stdout, "backup_path"));
    assert!(
        local_backup.starts_with(ws2_ord.join("backups")),
        "expected linked backup under ws2/.ord/backups, got: {}",
        local_backup.display()
    );
    assert!(
        local_backup.join("workspace").is_file(),
        "expected linked/.ord/workspace pointer file in backup"
    );
    assert_eq!(
        fs::read(local_backup.join("wc-state")).unwrap(),
        corrupt_wc_state
    );
    assert!(
        !local_backup.join("primary").exists(),
        "workspace-local repair should not create primary/ subdir"
    );

    // Neither linked nor primary working copy gains untracked backup files.
    for root in [ord.work(), ws2.clone()] {
        let has_root_backup = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".ord-backup-"));
        assert!(
            !has_root_backup,
            "unexpected .ord-backup-* in {}",
            root.display()
        );
    }
    let ws2_status = ord.run_in_process(["-C", ws2_arg, "status", "--json"]);
    assert_ok(&ws2_status, "linked status after local repair");
    let ws2_status_stdout = String::from_utf8(ws2_status.stdout).unwrap();
    assert!(
        ws2_status_stdout.contains("\"changes\":[]"),
        "expected clean linked workspace status: {ws2_status_stdout}"
    );

    // 2. Shared-state repair from linked workspace (`.ord/workspaces/ws2/root`)
    //    backs up both `repo.dir()` and `repo.workspace_dir()` into `primary/` and `workspace/`.
    let ws2_root_file = primary_ord.join("workspaces/ws2/root");
    fs::create_dir_all(ws2_root_file.parent().unwrap()).unwrap();
    let corrupt_root = b"\xff\xfe-invalid-utf8-workspace-root";
    fs::write(&ws2_root_file, corrupt_root).unwrap();

    let rep_shared = ord.run_in_process(["-C", ws2_arg, "verify", "--repair", "--yes", "--json"]);
    assert_ok(&rep_shared, "linked workspace shared repair");
    let rep_shared_stdout = String::from_utf8(rep_shared.stdout).unwrap();
    let shared_backup = PathBuf::from(extract_json_string_field(&rep_shared_stdout, "backup_path"));
    assert!(
        shared_backup.starts_with(ws2_ord.join("backups")),
        "expected linked shared backup under ws2/.ord/backups, got: {}",
        shared_backup.display()
    );
    assert_eq!(
        fs::read(shared_backup.join("primary/workspaces/ws2/root")).unwrap(),
        corrupt_root
    );
    assert!(
        shared_backup.join("workspace/workspace").is_file(),
        "expected workspace/workspace pointer file in shared backup"
    );
    assert!(!shared_backup.join("primary/backups").exists());
    assert!(!shared_backup.join("workspace/backups").exists());
}

#[test]
fn verify_repair_colocated_repo_leaves_git_status_clean() {
    let ord = OrdHarness::shared("repair-backups-colocated-git");
    assert_ok(&ord.run_in_process(["init"]), "colocated init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "initial"]), "save");

    let ord_dir = ord.work().join(".ord");
    fs::write(ord_dir.join("wc-state"), b"corrupt-colocated-wc-state").unwrap();

    let rep = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_ok(&rep, "colocated verify --repair --yes");
    assert_eq!(list_repair_backups(&ord_dir).len(), 1);

    let git_status = std::process::Command::new("git")
        .args(["status", "--short"])
        .current_dir(ord.work())
        .output()
        .expect("git status --short");
    assert_ok(&git_status, "git status --short");
    let git_stdout = String::from_utf8(git_status.stdout).unwrap();
    assert!(
        git_stdout.trim().is_empty(),
        "expected clean git status --short after repair, got:\n{git_stdout}"
    );
}
