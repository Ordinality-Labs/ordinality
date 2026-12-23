//! Windows-only Git bridge integration tests.
//!
//! These tests need Git for Windows' filesystem and conversion behavior. Linux
//! CI compiles the module to nothing; the Windows gate runs them.
#![cfg(windows)]

mod tests {
    use std::fs;
    use std::process::{Command, Output, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::cli_git_colocate::{git_ok, ok, ord_command};
    use crate::common::OrdHarness;
    use crate::git_common::{git, init_git};

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn save(ord: &OrdHarness, path: &str, bytes: &[u8], message: &str) {
        fs::write(ord.work().join(path), bytes).unwrap();
        ok(ord_command(ord, &["save", "-m", message]));
    }

    fn write_payload_blob(ord: &OrdHarness, bytes: &[u8]) -> String {
        fs::write(ord.work().join("payload.tmp"), bytes).unwrap();
        let blob = git_ok(ord, &["hash-object", "-w", "payload.tmp"]);
        fs::remove_file(ord.work().join("payload.tmp")).unwrap();
        String::from_utf8(blob).unwrap().trim().to_owned()
    }

    fn stage_cacheinfo(ord: &OrdHarness, mode: &str, blob: &str, path: &str) {
        let cacheinfo = format!("{mode},{blob},{path}");
        let out = git(
            ord,
            ["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
        );
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    fn autocrlf_true_round_trips_with_a_clean_git_status() {
        let ord = OrdHarness::shared("windows-autocrlf-roundtrip");
        init_git(&ord, "true");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "a.txt", b"one\r\ntwo\r\n", "crlf one");
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&ord, &["show", "HEAD:a.txt"]), b"one\ntwo\n");

        save(&ord, "a.txt", b"one\r\nthree\r\n", "crlf two");
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&ord, &["show", "HEAD:a.txt"]), b"one\nthree\n");
        assert_eq!(
            fs::read(ord.work().join("a.txt")).unwrap(),
            b"one\r\nthree\r\n"
        );
    }

    #[test]
    fn filemode_false_keeps_executable_entries() {
        let ord = OrdHarness::shared("windows-filemode-executable");
        init_git(&ord, "false");
        let config = git(&ord, ["config", "--local", "core.filemode", "false"]);
        assert!(config.status.success(), "{config:?}");
        let blob = write_payload_blob(&ord, b"echo executable\r\n");
        stage_cacheinfo(&ord, "100755", &blob, "tool.sh");
        let commit = git(&ord, ["commit", "-q", "-m", "executable"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(&ord, ["checkout", "-f", "HEAD", "--", "tool.sh"]);
        assert!(checkout.status.success(), "{checkout:?}");

        ok(ord_command(&ord, &["init"]));
        let status = ok(ord_command(&ord, &["status"]));
        assert!(status.status.success(), "{status:?}");
        ok(ord_command(
            &ord,
            &["save", "--allow-empty", "-m", "keep executable"],
        ));
        let entry = git_ok(&ord, &["ls-files", "-s", "tool.sh"]);
        assert!(entry.starts_with(b"100755 "), "{entry:?}");
        let tree = git_ok(&ord, &["ls-tree", "HEAD", "tool.sh"]);
        assert!(tree.starts_with(b"100755 "), "{tree:?}");
    }

    #[test]
    fn symlinks_git_writes_as_files_stay_symlinks() {
        let ord = OrdHarness::shared("windows-symlink-file");
        init_git(&ord, "false");
        let config = git(&ord, ["config", "--local", "core.symlinks", "false"]);
        assert!(config.status.success(), "{config:?}");
        let blob = write_payload_blob(&ord, b"target.txt");
        stage_cacheinfo(&ord, "120000", &blob, "link");
        let commit = git(&ord, ["commit", "-q", "-m", "symlink"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(&ord, ["checkout", "-f", "HEAD", "--", "link"]);
        assert!(checkout.status.success(), "{checkout:?}");
        assert_eq!(fs::read(ord.work().join("link")).unwrap(), b"target.txt");

        ok(ord_command(&ord, &["init"]));
        let status = ok(ord_command(&ord, &["status"]));
        let text = String::from_utf8_lossy(&status.stdout);
        assert!(!text.contains("deleted link"), "{text}");
        assert!(!text.contains("kind changed link"), "{text}");
        ok(ord_command(
            &ord,
            &["save", "--allow-empty", "-m", "keep link"],
        ));
        let tree = git_ok(&ord, &["ls-tree", "HEAD", "link"]);
        assert!(tree.starts_with(b"120000 "), "{tree:?}");
    }

    #[test]
    fn case_only_git_mv_imports_and_verifies() {
        let ord = OrdHarness::shared("windows-case-only-git-mv");
        init_git(&ord, "false");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "Name.txt", b"case rename\n", "before rename");
        let mv = git(&ord, ["mv", "-f", "Name.txt", "name.txt"]);
        assert!(mv.status.success(), "{mv:?}");
        let commit = git(&ord, ["commit", "-q", "-m", "case-only rename"]);
        assert!(commit.status.success(), "{commit:?}");

        ok(ord_command(&ord, &["git", "sync"]));
        ok(ord_command(&ord, &["verify"]));
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&ord, &["show", "HEAD:name.txt"]), b"case rename\n");
    }

    #[test]
    fn index_lock_held_by_a_second_process_retries_then_completes() {
        let ord = OrdHarness::shared("windows-index-lock-process");
        init_git(&ord, "false");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "note.txt", b"first\r\n", "first");
        let lock = ord.work().join(".git/index.lock");
        fs::write(&lock, b"held by a second process\r\n").unwrap();
        let ready = ord.dir().join("lock-ready");
        let release = ord.dir().join("lock-release");
        let script = ord.dir().join("hold-index-lock.ps1");
        fs::write(
            &script,
            "$lock = [System.IO.File]::Open($env:TEST_INDEX_LOCK, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)\r\n[System.IO.File]::WriteAllText($env:TEST_LOCK_READY, \"ready\")\r\nwhile (-not (Test-Path $env:TEST_LOCK_RELEASE)) { Start-Sleep -Milliseconds 25 }\r\n$lock.Close()\r\n",
        )
        .unwrap();
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .env("TEST_INDEX_LOCK", &lock)
            .env("TEST_LOCK_READY", &ready)
            .env("TEST_LOCK_RELEASE", &release)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !ready.exists() {
            if start.elapsed() >= Duration::from_secs(60) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("lock holder never started");
            }
            assert!(child.try_wait().unwrap().is_none(), "lock holder exited");
            thread::sleep(Duration::from_millis(10));
        }

        fs::write(ord.work().join("note.txt"), b"second\r\n").unwrap();
        let saved = ok(ord_command(&ord, &["save", "-m", "second"]));
        assert!(
            stderr(&saved).contains("Git index update is pending"),
            "{saved:?}"
        );
        fs::write(&release, b"release\r\n").unwrap();
        let holder = child.wait_with_output().unwrap();
        assert!(holder.status.success(), "{holder:?}");
        fs::remove_file(&lock).unwrap();

        ok(ord_command(&ord, &["git", "sync"]));
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn marker_repo_survives_git_clean_fdx_and_fd_x() {
        let ord = OrdHarness::shared("windows-marker-clean");
        init_git(&ord, "false");
        ok(ord_command(&ord, &["init"]));
        let oplog = ord.work().join(".ord/oplog");
        let before = fs::read(&oplog).unwrap();

        for flag in ["-fdx", "-fdX"] {
            let clean = git(&ord, ["clean", flag]);
            assert!(clean.status.success(), "git clean {flag}: {clean:?}");
            assert_eq!(fs::read(&oplog).unwrap(), before, "git clean {flag}");
            assert!(ord.work().join(".ord/.git/HEAD").is_file(), "{flag}");
            assert!(ord.work().join(".ord/git/config").is_file(), "{flag}");
        }
    }

    #[test]
    fn git_for_windows_reads_a_loose_object_written_by_ord() {
        let ord = OrdHarness::shared("windows-loose-object");
        init_git(&ord, "false");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "loose.txt", b"loose object bytes\r\n", "loose object");
        let id = git_ok(&ord, &["rev-parse", "HEAD"]);
        let id = String::from_utf8(id).unwrap().trim().to_owned();
        let (dir, rest) = id.split_at(2);
        let object = ord.work().join(".git/objects").join(dir).join(rest);
        assert!(
            object.is_file(),
            "HEAD was not written as a loose object: {object:?}"
        );

        let body = git_ok(&ord, &["cat-file", "commit", &id]);
        assert!(body.windows(10).any(|w| w == b"ord-change"), "{body:?}");
        let fsck = git(&ord, ["fsck", "--strict"]);
        assert!(fsck.status.success(), "{fsck:?}");
    }
}
