//! End-to-end CLI tests verifying `.ord/oplog` prefix integrity on writes
//! (`ord save`), cache-bypassing `ord doctor` diagnostics on mid-file
//! corruption, 0-byte logs, and non-`INIT` logs, and constant-time checkpoint
//! resume on read-only commands (`ord status`, `ord log`).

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
fn save_and_doctor_detect_mid_file_oplog_corruption_while_status_and_log_use_cache() {
    let ord = OrdHarness::shared("doctor-oplog-midfile-corruption");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    for i in 1..=3 {
        fs::write(ord.work().join("note.txt"), format!("revision {i}\n")).unwrap();
        assert_ok(
            &ord.run_in_process(["save", "-m", &format!("save {i}")]),
            &format!("save {i}"),
        );
    }

    let ord_dir = ord.work().join(".ord");
    let oplog_path = ord_dir.join("oplog");
    let cache_path = ord_dir.join("opindex.cache");
    let cache_before = fs::read(&cache_path).unwrap();
    assert!(
        cache_before.starts_with(b"ORDIDX\x00\x02"),
        "expected v2 opindex.cache"
    );

    // Flip 64 bytes inside frame 1 while keeping the final frame intact.
    let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
    let frame1_start = usize::try_from(ro_log.frames()[1].offset).unwrap();
    drop(ro_log);
    let mut oplog_bytes = fs::read(&oplog_path).unwrap();
    let corrupt_offset = frame1_start + 16;
    for byte in &mut oplog_bytes[corrupt_offset..corrupt_offset + 64] {
        *byte ^= 0xff;
    }
    fs::write(&oplog_path, &oplog_bytes).unwrap();

    // Daily read-only commands (`ord status --no-snapshot`, `ord log`) stay on
    // the boundary-checked checkpoint fast path without scanning bytes
    // `0..ckpt.oplog_offset`.
    assert_ok(
        &ord.run_in_process(["status", "--no-snapshot"]),
        "status --no-snapshot on cached checkpoint",
    );
    assert_ok(&ord.run_in_process(["log"]), "log on cached checkpoint");

    // A write command (`ord save`) must verify the prefix digest, fail with a
    // corruption error directing the user to `ord verify --repair`, and leave
    // `.ord/oplog` and `.ord/opindex.cache` unchanged.
    fs::write(ord.work().join("note.txt"), b"unsaved after corruption\n").unwrap();
    let save_out = ord.run_in_process(["save", "-m", "should fail"]);
    assert_ne!(
        save_out.status.code(),
        Some(0),
        "ord save must fail on mid-file oplog corruption"
    );
    let save_stderr = String::from_utf8(save_out.stderr).unwrap();
    assert!(
        save_stderr.contains("corrupt"),
        "expected corruption error in stderr, got: {save_stderr}"
    );
    assert!(
        save_stderr.contains("ord verify --repair"),
        "expected repair hint in stderr, got: {save_stderr}"
    );
    assert_eq!(
        fs::read(&oplog_path).unwrap(),
        oplog_bytes,
        "ord save must not append to a corrupt oplog"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "ord save must not rewrite opindex.cache on corruption"
    );

    // `ord doctor` and `ord doctor --strict` (human + JSON) must bypass the
    // cache, report `repository` as `error`, exit 1, and never mutate `.ord/`.
    let before = snapshot_tree(&ord_dir);
    for args in [
        vec!["doctor"],
        vec!["doctor", "--strict"],
        vec!["doctor", "--json"],
        vec!["doctor", "--strict", "--json"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {args:?}, stdout: {}, stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        if args.contains(&"--json") {
            assert!(stdout.contains("\"healthy\":false"), "{stdout}");
            assert!(
                stdout.contains("\"name\":\"repository\",\"status\":\"error\""),
                "{stdout}"
            );
        } else {
            assert!(stdout.contains("[error] repository:"), "{stdout}");
            assert!(stdout.contains("ord verify --repair"), "{stdout}");
        }
    }
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "ord doctor must not mutate .ord"
    );
}

#[test]
fn doctor_rejects_empty_and_non_init_oplog_without_mutating_ord() {
    let ord = OrdHarness::shared("doctor-empty-and-non-init-oplog");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "first"]), "save first");

    let ord_dir = ord.work().join(".ord");
    let oplog_path = ord_dir.join("oplog");
    let orig_oplog = fs::read(&oplog_path).unwrap();

    // 1. 0-byte `.ord/oplog` -> `ord doctor` and `ord doctor --strict` report
    // `repository` error and exit 1 without mutating `.ord/`.
    fs::write(&oplog_path, b"").unwrap();
    let before = snapshot_tree(&ord_dir);
    for args in [
        vec!["doctor"],
        vec!["doctor", "--strict"],
        vec!["doctor", "--json"],
        vec!["doctor", "--strict", "--json"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 on 0-byte oplog for {args:?}, stdout: {}, stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        if args.contains(&"--json") {
            assert!(stdout.contains("\"healthy\":false"), "{stdout}");
            assert!(
                stdout.contains("\"name\":\"repository\",\"status\":\"error\""),
                "{stdout}"
            );
        } else {
            assert!(stdout.contains("[error] repository:"), "{stdout}");
            assert!(stdout.contains("empty"), "{stdout}");
            assert!(stdout.contains("ord verify --repair"), "{stdout}");
        }
    }
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "ord doctor must not mutate .ord on 0-byte oplog"
    );

    // 2. Non-INIT first operation (strip frame 0 so frame 1 becomes frame 0).
    fs::write(&oplog_path, &orig_oplog).unwrap();
    let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
    let frame1_start = usize::try_from(ro_log.frames()[1].offset).unwrap();
    drop(ro_log);
    fs::write(&oplog_path, &orig_oplog[frame1_start..]).unwrap();
    let before = snapshot_tree(&ord_dir);
    for args in [vec!["doctor"], vec!["doctor", "--strict"]] {
        let out = ord.run_in_process(args.clone());
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 on non-INIT oplog for {args:?}, stdout: {}",
            String::from_utf8_lossy(&out.stdout),
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("[error] repository:"), "{stdout}");
        assert!(stdout.contains("not INIT"), "{stdout}");
    }
    assert_eq!(
        before,
        snapshot_tree(&ord_dir),
        "ord doctor must not mutate .ord on non-INIT oplog"
    );
}
