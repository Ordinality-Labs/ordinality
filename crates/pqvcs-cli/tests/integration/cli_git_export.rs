//! CLI examples for one-way export, locking and recovery.

mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::{Child, Command, Output, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo, LOCK_WAIT_ENV};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord, Origin};
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::View;
    use pqvcs_kernel::log::OpLogFile;
    use pqvcs_kernel::record::{op_type, LocalOperationRecord};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel_store::FsStore;

    use crate::cli_git_colocate::{git_ok, git_sync_ids, ord_command, GitProbe};
    use pqvcs_cli_test_support::git::{
        colocated_repo, colocated_with_save_repo, git, git_ignorecase, git_text, ok_ord_in_process,
        run_ord_in_process, run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::OrdHarness;

    const CHILD_TIMEOUT: Duration = Duration::from_secs(15);
    const POLL: Duration = Duration::from_millis(2);
    const MARKER: &str = ".ord/git/export-pending";

    fn save(ord: &OrdHarness, text: &str) {
        fs::write(ord.work().join("note.txt"), text).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["save", "-m", text.trim()]);
    }

    struct Running(Option<Child>);

    impl Running {
        fn start(mut command: Command) -> Self {
            let child = command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            Self(Some(child))
        }

        fn running(&mut self) -> bool {
            self.0.as_mut().unwrap().try_wait().unwrap().is_none()
        }

        fn finish(mut self) -> Output {
            let start = Instant::now();
            while self.running() {
                assert!(start.elapsed() < CHILD_TIMEOUT, "ord did not exit");
                thread::sleep(POLL);
            }
            self.0.take().unwrap().wait_with_output().unwrap()
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct PausedExport {
        child: Option<Running>,
        release: PathBuf,
        wait_for_probe_done: bool,
        _probe: GitProbe,
    }

    impl PausedExport {
        fn start(ord: &OrdHarness) -> Self {
            // Migrate to reftable so the export uses the `git update-ref`
            // subprocess fallback that the pause shim intercepts (the Files
            // backend updates refs in-process without spawning `git`).
            git_ok(ord, &["refs", "migrate", "--ref-format=reftable"]);
            let probe = GitProbe::new(ord);
            let ready = ord.dir().join("ref-transaction-ready");
            let release = ord.dir().join("release-ref-transaction");
            let mut command = probe.command(ord, &["save", "-m", "paused export"]);
            command
                .env("TEST_GIT_MODE", "pause")
                .env("TEST_GIT_READY", &ready)
                .env("TEST_GIT_RELEASE", &release);
            let mut paused = Self {
                child: Some(Running::start(command)),
                release,
                wait_for_probe_done: false,
                _probe: probe,
            };
            let start = Instant::now();
            while !ready.exists() {
                if !paused.child.as_mut().unwrap().running() {
                    let out = paused.child.take().unwrap().finish();
                    panic!("ord exited before the ref transaction: {out:?}");
                }
                assert!(start.elapsed() < CHILD_TIMEOUT, "never reached update-ref");
                thread::sleep(POLL);
            }
            paused.wait_for_probe_done = true;
            paused
        }

        fn finish(mut self) {
            fs::write(&self.release, "release\n").unwrap();
            let out = self.child.take().unwrap().finish();
            self.wait_for_probe_done = false;
            assert_eq!(out.status.code(), Some(0), "{out:?}");
        }
    }

    impl Drop for PausedExport {
        fn drop(&mut self) {
            let _ = fs::write(&self.release, "release\n");
            if !self.wait_for_probe_done {
                return;
            }
            drop(self.child.take());
            if let Some(file_name) = self.release.file_name() {
                let done = self
                    .release
                    .with_file_name(format!("{}.done", file_name.to_string_lossy()));
                let start = Instant::now();
                while !done.exists() && start.elapsed() < CHILD_TIMEOUT {
                    thread::sleep(POLL);
                }
            }
        }
    }

    #[test]
    fn commit_records_exist_before_the_export_operation_is_appended() {
        let ord = colocated_repo("export-record-order");
        fs::write(ord.work().join("note.txt"), "exported contents\n").unwrap();
        git_ok(&ord, &["add", "note.txt"]);
        let paused = PausedExport::start(&ord);

        let root = ord.work();
        let marker = fs::read_to_string(root.join(MARKER)).unwrap();
        let sync_id = marker
            .lines()
            .find_map(|line| line.strip_prefix("sync = "))
            .map(|id| ObjectId::parse(id).unwrap())
            .unwrap();
        let store = FsStore::new(root.join(".ord"), HashAlgorithm::Sha384);
        let planned = GitSyncRecord::decode(&store.get(&sync_id).unwrap()).unwrap();
        assert_eq!(planned.commits.len(), 1);
        let record_id = planned.commits.first().unwrap();
        let commit = GitCommitRecord::decode(&store.get(record_id).unwrap()).unwrap();
        assert_eq!(commit.origin, Origin::Exported);
        let git_id = hex::encode(commit.id.bytes());
        assert_eq!(git_ok(&ord, &["cat-file", "commit", &git_id]), commit.body);

        let (oplog, _) = OpLogFile::open_read_only(root.join(".ord/oplog")).unwrap();
        let saved = oplog
            .get(oplog.len() - 1)
            .unwrap()
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        assert_eq!(saved.operation_type, op_type::SAVE);
        let view = View::decode(&store.get(&saved.outputs[0]).unwrap()).unwrap();
        assert_eq!(view.branch(b"main"), Some(&commit.revision));
        let operations_before = oplog.len();
        drop(oplog);
        paused.finish();

        let repo = Repo::open(&root, LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(index.ops().last().unwrap().op_type, op_type::GIT_EXPORT);
        assert_eq!(index.ops().last().unwrap().position, operations_before);
        let sync_ids = git_sync_ids(&index);
        let recorded =
            GitSyncRecord::decode(&repo.store().get(sync_ids.last().unwrap()).unwrap()).unwrap();
        assert_eq!(recorded.commits, planned.commits);
        assert_eq!(git_text(&ord, &["rev-parse", "HEAD"]), git_id);
    }

    #[test]
    fn next_export_rebuilds_a_pruned_commit_after_undo() {
        let ord = colocated_with_save_repo("export-pruned");
        let first = git_text(&ord, &["rev-parse", "HEAD"]);
        save(&ord, "second\n");
        let second = git_text(&ord, &["rev-parse", "HEAD"]);
        let body = git_ok(&ord, &["cat-file", "commit", &second]);
        assert_ne!(first, second);

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
        assert_eq!(git_text(&ord, &["rev-parse", "HEAD"]), first);
        let undo_id = {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let (index, _) = OpIndex::open_read_only(&repo).unwrap();
            index
                .ops()
                .iter()
                .rev()
                .find(|op| op.op_type == op_type::UNDO)
                .unwrap()
                .op_id
                .render()
        };
        git_ok(
            &ord,
            &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
        );
        let missing = git(&ord, ["cat-file", "-e", &second]);
        assert!(!missing.status.success(), "git gc did not prune {second}");

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo", "--op", &undo_id]);
        assert_eq!(git_text(&ord, &["rev-parse", "HEAD"]), second);
        assert_eq!(git_ok(&ord, &["cat-file", "commit", &second]), body);
        assert_eq!(git_ok(&ord, &["show", "HEAD:note.txt"]), b"second\n");
        git_ok(&ord, &["fsck", "--strict"]);
    }

    fn mapping_lines(ord: &OrdHarness) -> Vec<String> {
        let out = pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "mapping"]);
        assert!(out.stderr.is_empty(), "{out:?}");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn mapping_lists_a_commit_git_gc_pruned_after_undo() {
        let ord = colocated_with_save_repo("mapping-pruned");
        let first = git_text(&ord, &["rev-parse", "HEAD"]);
        save(&ord, "second\n");
        let second = git_text(&ord, &["rev-parse", "HEAD"]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
        git_ok(
            &ord,
            &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
        );
        assert!(!git(&ord, ["cat-file", "-e", &second]).status.success());

        let lines = mapping_lines(&ord);
        let mut sorted = lines.clone();
        sorted.sort();
        assert_eq!(lines, sorted, "sorted output");
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let mut recorded = Vec::new();
        for sync_id in git_sync_ids(&index) {
            let sync = GitSyncRecord::decode(&repo.store().get(&sync_id).unwrap()).unwrap();
            for commit_id in &sync.commits {
                let commit =
                    GitCommitRecord::decode(&repo.store().get(commit_id).unwrap()).unwrap();
                recorded.push(format!(
                    "{} {}",
                    hex::encode(commit.id.bytes()),
                    commit.revision.render()
                ));
            }
        }
        recorded.sort();
        recorded.dedup();
        assert_eq!(lines, recorded);
        for id in [&first, &second] {
            assert!(
                lines
                    .iter()
                    .any(|line| line.split(' ').next() == Some(id.as_str())),
                "{id} is not listed in {lines:?}"
            );
        }
        assert_eq!(git_text(&ord, &["rev-parse", "HEAD"]), first);
    }

    #[test]
    fn mapping_is_empty_without_colocated_git() {
        let ord = OrdHarness::shared("mapping-no-git");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init", "--no-git"]);
        save(&ord, "first\n");
        assert!(mapping_lines(&ord).is_empty());
        assert!(!ord.work().join(".git").exists());
    }

    #[test]
    fn index_lock_leaves_pending_update_until_the_next_command() {
        let ord = colocated_with_save_repo("export-index-lock");
        let index_path = ord.work().join(".git/index");
        let before = fs::read(&index_path).unwrap();
        let lock_path = ord.work().join(".git/index.lock");
        fs::write(&lock_path, "external Git lock\n").unwrap();
        let lock = fs::OpenOptions::new().write(true).open(&lock_path).unwrap();
        fs::write(ord.work().join("note.txt"), "second\n").unwrap();

        let retry_count = pqvcs_cli::git::index::INDEX_LOCK_BACKOFF_MS.len() as u64;
        let test_retry_ms: u64 = 2;
        #[cfg(debug_assertions)]
        let retry_delay = test_retry_ms.to_string();
        #[cfg(debug_assertions)]
        let extra_env = [(
            pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV,
            Some(std::ffi::OsStr::new(&retry_delay)),
        )];
        #[cfg(not(debug_assertions))]
        let extra_env: [(&str, Option<&std::ffi::OsStr>); 0] = [];
        let expected_min_wait = if cfg!(debug_assertions) {
            Duration::from_millis(test_retry_ms * retry_count)
        } else {
            Duration::from_millis(1550)
        };

        let start = Instant::now();
        let out =
            run_ord_in_process_with_env(&ord, &ord.work(), ["save", "-m", "second"], &extra_env);
        assert!(out.status.success(), "{out:?}");
        assert!(
            start.elapsed() >= expected_min_wait,
            "index retries were skipped"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Git index update is pending"), "{stderr}");
        assert!(stderr.contains(".git/index.lock"), "{stderr}");
        let marker = ord.work().join(MARKER);
        assert!(fs::read_to_string(&marker)
            .unwrap()
            .lines()
            .any(|line| line == "index = pending"));
        assert_eq!(fs::read(&index_path).unwrap(), before);
        assert_eq!(git_ok(&ord, &["show", "HEAD:note.txt"]), b"second\n");
        assert_eq!(git_ok(&ord, &["show", ":note.txt"]), b"first\n");
        drop(lock);
        assert_eq!(fs::read(&lock_path).unwrap(), b"external Git lock\n");
        fs::remove_file(&lock_path).unwrap();

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert!(!marker.exists());
        assert!(!lock_path.exists());
        assert_eq!(git_ok(&ord, &["show", ":note.txt"]), b"second\n");
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn second_ord_waits_for_the_repository_lock_during_export() {
        let ord = colocated_repo("export-repo-lock");
        fs::write(ord.work().join("note.txt"), "only one writer\n").unwrap();
        let paused = PausedExport::start(&ord);
        for path in [".git/index.lock", ".git/refs/heads/main.lock"] {
            assert!(!ord.work().join(path).exists(), "Bridge wrote {path}");
        }

        let mut wait = ord_command(&ord, &["git", "sync"]);
        wait.env(LOCK_WAIT_ENV, "60000");
        let mut waiting = Running::start(wait);

        for wait_ms in [0, 10] {
            let mut probe = ord_command(&ord, &["git", "sync"]);
            probe.env(LOCK_WAIT_ENV, wait_ms.to_string());
            let start = Instant::now();
            let out = Running::start(probe).finish();
            assert_eq!(out.status.code(), Some(1), "wait={wait_ms} ms: {out:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("locked by another ord process"),
                "wait={wait_ms} ms: {out:?}"
            );
            assert!(
                start.elapsed() >= Duration::from_millis(wait_ms),
                "ord reported contention before its {wait_ms} ms lock wait: {out:?}"
            );
        }

        assert!(
            waiting.running(),
            "second ord exited before the export was released: {:?}",
            waiting.finish()
        );
        paused.finish();
        let out = waiting.finish();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(!ord.work().join(MARKER).exists());
        assert_eq!(
            git_ok(&ord, &["show", "HEAD:note.txt"]),
            b"only one writer\n"
        );

        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(
            git_sync_ids(&index).len(),
            2,
            "init sync plus the single export"
        );
    }

    #[test]
    fn export_error_reports_git_failure_and_the_already_recorded_operation() {
        let ord = OrdHarness::shared("export-failure-status");
        let init = run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            ["init"],
            &[(
                "GIT_DEFAULT_REF_FORMAT",
                Some(std::ffi::OsStr::new("files")),
            )],
        );
        assert!(init.status.success(), "{init:?}");
        pqvcs_cli_test_support::git::append_git_config(
            &ord,
            "\n[core]\n\tfilesRefLockTimeout = 0\n",
        );
        let usage = run_ord_in_process(&ord, &["git", "sync", "--invalid"]);
        assert_eq!(usage.status.code(), Some(2), "{usage:?}");
        save(&ord, "before failure\n");
        let head = git_text(&ord, &["rev-parse", "HEAD"]);
        let syncs = {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            git_sync_ids(&OpIndex::open_read_only(&repo).unwrap().0)
        };
        let lock_path = ord.work().join(".git/refs/heads/main.lock");
        fs::write(lock_path, "external Git ref lock\n").unwrap();
        let out = run_ord_in_process(
            &ord,
            &["save", "--allow-empty", "-m", "recorded but not exported"],
        );
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Git command 'update-ref' failed (exit status 128)"),
            "{stderr}"
        );
        assert!(
            stderr.contains("cannot lock ref 'refs/heads/main'") && stderr.contains("main.lock"),
            "{stderr}"
        );
        assert!(stderr.contains(r"\x0a"), "{stderr}");
        let lines: Vec<&str> = stderr.lines().collect();
        assert_eq!(lines.len(), 2, "unescaped Git stderr: {stderr}");
        assert!(lines[0].starts_with("ord: "), "{stderr}");
        assert_eq!(lines[1], "hint: run 'ord undo' to take it back");
        assert_eq!(git_text(&ord, &["rev-parse", "HEAD"]), head);

        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(git_sync_ids(&index), syncs);
        let saved = index.ops().last().unwrap();
        assert_eq!(saved.op_type, op_type::SAVE);
        let id = saved.op_id.render();
        let prefix = id.split_once(':').unwrap().1.get(..12).unwrap();
        assert!(
            stderr.contains(&format!("recorded operation sha384:{prefix}")),
            "{stderr}"
        );
        assert!(stderr.contains("run 'ord undo'"), "{stderr}");
    }

    #[test]
    fn recovery_warns_and_keeps_a_ref_whose_target_commit_is_missing() {
        let ord = colocated_with_save_repo("export-missing-target-warning");
        struct ReleaseOnDrop(PathBuf);

        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                let _ = fs::write(&self.0, "release\n");
            }
        }

        let before = git_text(&ord, &["rev-parse", "refs/heads/main"]);
        git_ok(&ord, &["refs", "migrate", "--ref-format=reftable"]);
        fs::write(ord.work().join("note.txt"), "second\n").unwrap();
        let probe = GitProbe::new(&ord);
        let export_ready = ord.dir().join("missing-target-save-ready");
        let export_release = ord.dir().join("missing-target-save-release");
        let _release_on_drop = ReleaseOnDrop(export_release.clone());
        let mut command = probe.command(&ord, &["save", "-m", "paused export"]);
        command
            .env("TEST_GIT_MODE", "pause")
            .env("TEST_GIT_READY", &export_ready)
            .env("TEST_GIT_RELEASE", &export_release);
        let mut export_running = Running::start(command);
        let start = Instant::now();
        while !export_ready.exists() {
            assert!(export_running.running(), "ord exited before the export");
            assert!(start.elapsed() < CHILD_TIMEOUT, "never reached update-ref");
            thread::sleep(POLL);
        }
        drop(export_running);

        let marker = ord.work().join(MARKER);
        let text = fs::read_to_string(&marker).unwrap();
        let missing = GitId::new(pqvcs_kernel::git::ObjectFormat::Sha1, &[0xee; 20]).unwrap();
        let planned = GitSyncRecord::new(
            pqvcs_kernel::git::ObjectFormat::Sha1,
            pqvcs_kernel::git::HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![(b"refs/heads/main".to_vec(), missing.clone())],
            vec![],
            vec![],
        )
        .unwrap();
        let store = FsStore::new(ord.work().join(".ord"), HashAlgorithm::Sha384);
        let sync_id = store.put(&planned.encode().unwrap()).unwrap();
        let missing_hex = hex::encode(missing.bytes());
        let rewritten: String = text
            .lines()
            .map(|line| {
                if line.starts_with("sync = ") {
                    format!("sync = {}", sync_id.render())
                } else if line.starts_with("before-head-commit = ") {
                    format!("before-head-commit = {missing_hex}")
                } else {
                    line.to_owned()
                }
            })
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&marker, rewritten).unwrap();

        let ready = ord.dir().join("missing-target-ref-transaction-ready");
        let release = ord.dir().join("missing-target-release-ref-transaction");
        let mut command = probe.command(&ord, &["git", "sync"]);
        command
            .env("TEST_GIT_MODE", "pause")
            .env("TEST_GIT_READY", &ready)
            .env("TEST_GIT_RELEASE", &release);
        let mut running = Running::start(command);
        let start = Instant::now();
        while !ready.exists() {
            assert!(running.running(), "ord exited before the fresh export");
            assert!(start.elapsed() < CHILD_TIMEOUT, "never reached update-ref");
            thread::sleep(POLL);
        }
        assert_eq!(git_text(&ord, &["rev-parse", "refs/heads/main"]), before);

        fs::write(&release, "release\n").unwrap();
        let out = running.finish();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!(
                "left refs/heads/main unchanged during export recovery: target commit {missing_hex} is missing from Git"
            )),
            "{stderr}"
        );
        assert!(!marker.exists());

        let export_done = export_release.with_file_name(format!(
            "{}.done",
            export_release.file_name().unwrap().to_string_lossy()
        ));
        fs::write(&export_release, "release\n").unwrap();
        let start = Instant::now();
        while !export_done.exists() {
            assert!(
                start.elapsed() < CHILD_TIMEOUT,
                "the paused export child did not finish"
            );
            thread::sleep(POLL);
        }
    }

    #[test]
    fn recovery_warns_when_git_moved_head() {
        let ord = colocated_repo("export-head-drift-warning");
        fs::write(ord.work().join("note.txt"), "first\n").unwrap();
        let mut paused = PausedExport::start(&ord);
        drop(paused.child.take());
        git_ok(&ord, &["symbolic-ref", "HEAD", "refs/heads/topic"]);

        let out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "left HEAD unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'"
            ),
            "{stderr}"
        );
    }

    #[test]
    fn legacy_recovery_warns_and_keeps_a_ref_git_moved() {
        let ord = colocated_with_save_repo("export-legacy-drift-warning");
        fs::write(ord.work().join("note.txt"), "second\n").unwrap();
        let mut paused = PausedExport::start(&ord);
        drop(paused.child.take());

        let marker = ord.work().join(MARKER);
        let text = fs::read_to_string(&marker).unwrap();
        let legacy: String = text
            .lines()
            .filter(|line| {
                !line.starts_with("before-head = ")
                    && !line.starts_with("before-head-commit = ")
                    && !line.starts_with("before-ref = ")
            })
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&marker, legacy).unwrap();
        git_ok(
            &ord,
            &["commit", "-q", "--allow-empty", "-m", "made in Git"],
        );
        let moved = git_text(&ord, &["rev-parse", "refs/heads/main"]);

        let out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "left refs/heads/main unchanged during export recovery: it changed in Git"
            ),
            "{stderr}"
        );
        assert_eq!(git_text(&ord, &["rev-parse", "refs/heads/main"]), moved);
        assert!(!marker.exists());
    }

    fn loose_object_exists(ord: &OrdHarness, hex_id: &str) -> bool {
        let (shard, name) = hex_id.split_at(2);
        ord.work()
            .join(".git/objects")
            .join(shard)
            .join(name)
            .is_file()
    }

    #[test]
    fn consecutive_clean_saves_skip_git_write_tree() {
        let ord = colocated_with_save_repo("export-index-cache-clean");
        assert!(ord.work().join(".ord/git/last-index-state").is_file());
        let probe = GitProbe::new(&ord);

        fs::write(ord.work().join("note.txt"), "second\n").unwrap();
        probe.ok_in_process(&ord, &["save", "-m", "second"]);
        let starts = probe.starts();
        assert!(
            !starts.lines().any(|verb| verb == "write-tree"),
            "a clean consecutive save spawned write-tree: {starts}"
        );
    }

    #[test]
    fn git_add_invalidates_the_index_cache_and_is_rescued() {
        let ord = colocated_with_save_repo("export-index-cache-rescue");
        let probe = GitProbe::new(&ord);

        fs::write(ord.work().join("note.txt"), "staged\n").unwrap();
        git_ok(&ord, &["add", "note.txt"]);
        fs::write(ord.work().join("note.txt"), "unstaged\n").unwrap();
        probe.ok_in_process(&ord, &["save", "-m", "after staging"]);
        let starts = probe.starts();
        assert!(
            !starts.lines().any(|verb| verb == "write-tree"),
            "DIRC v2/v3 rescue should write staged trees in process without spawning write-tree: {starts}"
        );
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(
            index
                .ops()
                .iter()
                .filter(|op| op.op_type == op_type::RESCUE)
                .count(),
            1
        );
        assert!(
            git_ok(&ord, &["diff", "--cached", "--raw", "-z"]).is_empty(),
            "index should match HEAD after rescuing staged work"
        );
    }

    #[test]
    fn packed_mapped_commits_still_resolve_without_being_rehydrated() {
        let ord = colocated_with_save_repo("export-packed-mapped-commit");
        let first = git_text(&ord, &["rev-parse", "HEAD"]);
        git_ok(&ord, &["gc", "--prune=now"]);
        assert!(
            !loose_object_exists(&ord, &first),
            "git gc left the first commit loose"
        );

        save(&ord, "second\n");
        let second = git_text(&ord, &["rev-parse", "HEAD"]);
        assert_eq!(git_text(&ord, &["rev-parse", "HEAD^"]), first);
        assert!(
            !loose_object_exists(&ord, &first),
            "the packed parent commit was unnecessarily rehydrated"
        );
        assert!(loose_object_exists(&ord, &second));
        git_ok(&ord, &["fsck", "--strict"]);
    }

    #[test]
    fn no_change_on_the_files_ref_store_starts_no_git_child() {
        let ord = colocated_repo("export-no-change");
        let probe = GitProbe::new(&ord);
        let ignorecase = git_ignorecase(&ord);
        probe.clear();
        fs::write(ord.work().join("note.txt"), "packed tip\n").unwrap();
        probe.ok_in_process(&ord, &["save", "-m", "packed tip"]);
        assert!(
            !probe
                .starts()
                .lines()
                .any(|verb| matches!(verb, "write-tree" | "read-tree")
                    || (!ignorecase && verb == "update-ref")),
            "save on Files ref backend should not spawn ref/index git children: {}",
            probe.starts()
        );
        assert!(!git_text(&ord, &["rev-parse", "HEAD"]).is_empty());
        git_ok(&ord, &["pack-refs", "--all"]);
        assert!(ord.work().join(".git/packed-refs").is_file());
        assert!(!ord.work().join(".git/refs/heads/main").exists());
        let oplog = ord.work().join(".ord/oplog");
        let before = fs::read(&oplog).unwrap();
        probe.clear();

        probe.ok_in_process(&ord, &["status"]);
        assert_eq!(
            probe.starts(),
            "",
            "status started Git on the no-change path"
        );
        assert_eq!(fs::read(&oplog).unwrap(), before);
    }

    #[test]
    fn save_and_loose_delete_avoid_git_update_ref_on_ignorecase_and_worktree() {
        let ord = colocated_with_save_repo("export-ignorecase-and-loose-delete");
        git_ok(&ord, &["config", "--local", "core.ignorecase", "true"]);
        let probe = GitProbe::new(&ord);
        // Warm Git config/version cache after modifying .git/config.
        probe.ok_in_process(&ord, &["status"]);

        // 1. Normal `ord save` on a repo with `core.ignorecase = true`.
        probe.clear();
        fs::write(ord.work().join("note.txt"), "ignorecase save\n").unwrap();
        probe.ok_in_process(&ord, &["save", "-m", "ignorecase save"]);
        assert_eq!(
            probe.starts(),
            "",
            "ord save on core.ignorecase=true must not spawn git: {}",
            probe.starts()
        );

        // 2. Loose-only `ord branch delete` while `packed-refs` exists.
        probe.ok_in_process(&ord, &["branch", "create", "old-packed"]);
        git_ok(&ord, &["pack-refs", "--all"]);
        assert!(ord.work().join(".git/packed-refs").is_file());
        // Advance `main` so `HEAD`'s branch is loose while older refs remain packed.
        fs::write(ord.work().join("note.txt"), "after pack\n").unwrap();
        probe.ok_in_process(&ord, &["save", "-m", "after pack"]);
        probe.ok_in_process(&ord, &["branch", "create", "loose-tmp"]);
        assert!(ord.work().join(".git/refs/heads/loose-tmp").is_file());
        probe.clear();
        probe.ok_in_process(&ord, &["branch", "delete", "loose-tmp"]);
        assert_eq!(
            probe.starts(),
            "",
            "loose-only ord branch delete with packed-refs must not spawn git: {}",
            probe.starts()
        );
        assert!(!ord.work().join(".git/refs/heads/loose-tmp").exists());

        // Deleting a packed branch must fall back to `git update-ref`.
        probe.clear();
        probe.ok_in_process(&ord, &["branch", "delete", "old-packed"]);
        assert!(
            probe.starts().lines().any(|verb| verb == "update-ref"),
            "deleting a packed branch must fall back to git update-ref: {}",
            probe.starts()
        );

        // 3. `ord save` inside a linked worktree with `core.ignorecase = true`.
        ok_ord_in_process(&ord, &["branch", "create", "wt-branch"]);
        let wt_dir = ord.work().parent().unwrap().join("linked-wt");
        git_ok(
            &ord,
            &[
                "worktree",
                "add",
                "-q",
                wt_dir.to_str().unwrap(),
                "wt-branch",
            ],
        );
        let wt_init = probe.run_in_process_with_env(&ord, &wt_dir, ["init", "--git"], &[]);
        assert!(wt_init.status.success(), "{wt_init:?}");
        let wt_status = probe.run_in_process_with_env(&ord, &wt_dir, ["status"], &[]);
        assert!(wt_status.status.success(), "{wt_status:?}");

        probe.clear();
        fs::write(wt_dir.join("note.txt"), "worktree save\n").unwrap();
        let wt_save =
            probe.run_in_process_with_env(&ord, &wt_dir, ["save", "-m", "worktree save"], &[]);
        assert!(wt_save.status.success(), "{wt_save:?}");
        assert_eq!(
            probe.starts(),
            "",
            "ord save in linked worktree must not spawn git: {}",
            probe.starts()
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn staged_colocated_save_reuses_cached_trees_with_zero_attr_tree_decodes() {
        let ord = colocated_repo("staged-save-cached-trees");
        for i in 0..20 {
            let dir = ord.work().join(format!("d{i:02}/sub"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        }
        fs::write(ord.work().join(".gitattributes"), "*.txt text\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "initial tree"]);

        // 1. Single-file edit: scan populates BridgeContext.snapshot_tree.cached_trees,
        // so staged colocated export performs zero redundant packfile Tree decodes.
        fs::write(ord.work().join("d03/sub/file.txt"), "edited v2\n").unwrap();
        let _ = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "single edit"]);
        let edit_decodes = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();
        assert_eq!(
            edit_decodes, 0,
            "staged colocated single-file save must reuse scan-cached trees with 0 attr tree decodes (got {edit_decodes})"
        );
        assert_eq!(git_text(&ord, &["status", "--porcelain"]), "");
        assert_eq!(
            git_text(&ord, &["show", "HEAD:d03/sub/file.txt"]),
            "edited v2"
        );

        // 2. Editing `.gitattributes` still reflects updated attribute rules
        // while reusing scan-cached trees with zero redundant decodes.
        fs::write(ord.work().join(".gitattributes"), "*.txt text eol=lf\n").unwrap();
        fs::write(ord.work().join("d07/sub/file.txt"), "crlf-to-lf\r\n").unwrap();
        let _ = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();
        pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["save", "-m", "update gitattributes"],
        );
        let attr_decodes = pqvcs_cli_git::git::attributes::take_ord_attr_tree_decodes();
        assert_eq!(
            attr_decodes, 0,
            "staged colocated save editing .gitattributes must reuse scan-cached trees (got {attr_decodes})"
        );
        assert_eq!(git_text(&ord, &["status", "--porcelain"]), "");
        assert_eq!(
            git_ok(&ord, &["cat-file", "blob", "HEAD:d07/sub/file.txt"]),
            b"crlf-to-lf\n"
        );
    }
}
