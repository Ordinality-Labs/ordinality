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

    use crate::cli_git_colocate::{git_ok, ok, sor_command};
    use crate::common::Sor;
    use crate::git_common::{git, init_git, ENV_LOCK};

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn save(sor: &Sor, path: &str, bytes: &[u8], message: &str) {
        fs::write(sor.work().join(path), bytes).unwrap();
        ok(sor_command(sor, &["save", "-m", message]));
    }

    fn write_payload_blob(sor: &Sor, bytes: &[u8]) -> String {
        fs::write(sor.work().join("payload.tmp"), bytes).unwrap();
        let blob = git_ok(sor, &["hash-object", "-w", "payload.tmp"]);
        fs::remove_file(sor.work().join("payload.tmp")).unwrap();
        String::from_utf8(blob).unwrap().trim().to_owned()
    }

    fn stage_cacheinfo(sor: &Sor, mode: &str, blob: &str, path: &str) {
        let cacheinfo = format!("{mode},{blob},{path}");
        let out = git(
            sor,
            ["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
        );
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    fn autocrlf_true_round_trips_with_a_clean_git_status() {
        let _lock = env_lock();
        let sor = Sor::new("windows-autocrlf-roundtrip");
        init_git(&sor, "true");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "a.txt", b"one\r\ntwo\r\n", "crlf one");
        assert!(git_ok(&sor, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&sor, &["show", "HEAD:a.txt"]), b"one\ntwo\n");

        save(&sor, "a.txt", b"one\r\nthree\r\n", "crlf two");
        assert!(git_ok(&sor, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&sor, &["show", "HEAD:a.txt"]), b"one\nthree\n");
        assert_eq!(
            fs::read(sor.work().join("a.txt")).unwrap(),
            b"one\r\nthree\r\n"
        );
    }

    #[test]
    fn filemode_false_keeps_executable_entries() {
        let _lock = env_lock();
        let sor = Sor::new("windows-filemode-executable");
        init_git(&sor, "false");
        let config = git(&sor, ["config", "--local", "core.filemode", "false"]);
        assert!(config.status.success(), "{config:?}");
        let blob = write_payload_blob(&sor, b"echo executable\r\n");
        stage_cacheinfo(&sor, "100755", &blob, "tool.sh");
        let commit = git(&sor, ["commit", "-q", "-m", "executable"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(&sor, ["checkout", "-f", "HEAD", "--", "tool.sh"]);
        assert!(checkout.status.success(), "{checkout:?}");

        ok(sor_command(&sor, &["init"]));
        let status = ok(sor_command(&sor, &["status"]));
        assert!(status.status.success(), "{status:?}");
        ok(sor_command(
            &sor,
            &["save", "--allow-empty", "-m", "keep executable"],
        ));
        let entry = git_ok(&sor, &["ls-files", "-s", "tool.sh"]);
        assert!(entry.starts_with(b"100755 "), "{entry:?}");
        let tree = git_ok(&sor, &["ls-tree", "HEAD", "tool.sh"]);
        assert!(tree.starts_with(b"100755 "), "{tree:?}");
    }

    #[test]
    fn symlinks_git_writes_as_files_stay_symlinks() {
        let _lock = env_lock();
        let sor = Sor::new("windows-symlink-file");
        init_git(&sor, "false");
        let config = git(&sor, ["config", "--local", "core.symlinks", "false"]);
        assert!(config.status.success(), "{config:?}");
        let blob = write_payload_blob(&sor, b"target.txt");
        stage_cacheinfo(&sor, "120000", &blob, "link");
        let commit = git(&sor, ["commit", "-q", "-m", "symlink"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(&sor, ["checkout", "-f", "HEAD", "--", "link"]);
        assert!(checkout.status.success(), "{checkout:?}");
        assert_eq!(fs::read(sor.work().join("link")).unwrap(), b"target.txt");

        ok(sor_command(&sor, &["init"]));
        let status = ok(sor_command(&sor, &["status"]));
        let text = String::from_utf8_lossy(&status.stdout);
        assert!(!text.contains("deleted link"), "{text}");
        assert!(!text.contains("kind changed link"), "{text}");
        ok(sor_command(
            &sor,
            &["save", "--allow-empty", "-m", "keep link"],
        ));
        let tree = git_ok(&sor, &["ls-tree", "HEAD", "link"]);
        assert!(tree.starts_with(b"120000 "), "{tree:?}");
    }

    #[test]
    fn case_only_git_mv_imports_and_verifies() {
        let _lock = env_lock();
        let sor = Sor::new("windows-case-only-git-mv");
        init_git(&sor, "false");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "Name.txt", b"case rename\n", "before rename");
        let mv = git(&sor, ["mv", "-f", "Name.txt", "name.txt"]);
        assert!(mv.status.success(), "{mv:?}");
        let commit = git(&sor, ["commit", "-q", "-m", "case-only rename"]);
        assert!(commit.status.success(), "{commit:?}");

        ok(sor_command(&sor, &["git", "sync"]));
        ok(sor_command(&sor, &["verify"]));
        assert!(git_ok(&sor, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&sor, &["show", "HEAD:name.txt"]), b"case rename\n");
    }

    #[test]
    fn index_lock_held_by_a_second_process_retries_then_completes() {
        let _lock = env_lock();
        let sor = Sor::new("windows-index-lock-process");
        init_git(&sor, "false");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "note.txt", b"first\r\n", "first");
        let lock = sor.work().join(".git/index.lock");
        fs::write(&lock, b"held by a second process\r\n").unwrap();
        let ready = sor.dir().join("lock-ready");
        let release = sor.dir().join("lock-release");
        let script = sor.dir().join("hold-index-lock.ps1");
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

        fs::write(sor.work().join("note.txt"), b"second\r\n").unwrap();
        let saved = ok(sor_command(&sor, &["save", "-m", "second"]));
        assert!(
            stderr(&saved).contains("Git index update is pending"),
            "{saved:?}"
        );
        fs::write(&release, b"release\r\n").unwrap();
        let holder = child.wait_with_output().unwrap();
        assert!(holder.status.success(), "{holder:?}");
        fs::remove_file(&lock).unwrap();

        ok(sor_command(&sor, &["git", "sync"]));
        assert!(git_ok(&sor, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn marker_repo_survives_git_clean_fdx_and_fd_x() {
        let _lock = env_lock();
        let sor = Sor::new("windows-marker-clean");
        init_git(&sor, "false");
        ok(sor_command(&sor, &["init"]));
        let oplog = sor.work().join(".sor/oplog");
        let before = fs::read(&oplog).unwrap();

        for flag in ["-fdx", "-fdX"] {
            let clean = git(&sor, ["clean", flag]);
            assert!(clean.status.success(), "git clean {flag}: {clean:?}");
            assert_eq!(fs::read(&oplog).unwrap(), before, "git clean {flag}");
            assert!(sor.work().join(".sor/.git/HEAD").is_file(), "{flag}");
            assert!(sor.work().join(".sor/git/config").is_file(), "{flag}");
        }
    }

    #[test]
    fn git_for_windows_reads_a_loose_object_written_by_sor() {
        let _lock = env_lock();
        let sor = Sor::new("windows-loose-object");
        init_git(&sor, "false");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "loose.txt", b"loose object bytes\r\n", "loose object");
        let id = git_ok(&sor, &["rev-parse", "HEAD"]);
        let id = String::from_utf8(id).unwrap().trim().to_owned();
        let (dir, rest) = id.split_at(2);
        let object = sor.work().join(".git/objects").join(dir).join(rest);
        assert!(
            object.is_file(),
            "HEAD was not written as a loose object: {object:?}"
        );

        let body = git_ok(&sor, &["cat-file", "commit", &id]);
        assert!(body.windows(10).any(|w| w == b"sor-change"), "{body:?}");
        let fsck = git(&sor, ["fsck", "--strict"]);
        assert!(fsck.status.success(), "{fsck:?}");
    }
}
