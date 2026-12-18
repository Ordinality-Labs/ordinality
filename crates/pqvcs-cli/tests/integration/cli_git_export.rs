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
    use pqvcs_kernel::store::{FsStore, ObjectStore};

    use crate::cli_git_colocate::{git_ok, git_sync_ids, ok, sor_command, GitProbe};
    use crate::common::Sor;
    use crate::git_common::{git, init_git};

    const CHILD_TIMEOUT: Duration = Duration::from_secs(15);
    const POLL: Duration = Duration::from_millis(10);
    const MARKER: &str = ".sor/git/export-pending";

    fn save(sor: &Sor, text: &str) {
        fs::write(sor.work().join("note.txt"), text).unwrap();
        ok(sor_command(sor, &["save", "-m", text.trim()]));
    }

    fn git_text(sor: &Sor, args: &[&str]) -> String {
        String::from_utf8(git_ok(sor, args))
            .unwrap()
            .trim()
            .to_owned()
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
        fn start(sor: &Sor) -> Self {
            let probe = GitProbe::new(sor);
            let ready = sor.dir().join("ref-transaction-ready");
            let release = sor.dir().join("release-ref-transaction");
            let mut command = probe.command(sor, &["save", "-m", "paused export"]);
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
        let sor = Sor::new("export-record-order");
        ok(sor_command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "exported contents\n").unwrap();
        git_ok(&sor, &["add", "note.txt"]);
        let paused = PausedExport::start(&sor);

        let root = sor.work();
        let marker = fs::read_to_string(root.join(MARKER)).unwrap();
        let sync_id = marker
            .lines()
            .find_map(|line| line.strip_prefix("sync = "))
            .map(|id| ObjectId::parse(id).unwrap())
            .unwrap();
        let store = FsStore::new(root.join(".sor"), HashAlgorithm::Sha384);
        let planned = GitSyncRecord::decode(&store.get(&sync_id).unwrap()).unwrap();
        assert_eq!(planned.commits.len(), 1);
        let record_id = planned.commits.first().unwrap();
        let commit = GitCommitRecord::decode(&store.get(record_id).unwrap()).unwrap();
        assert_eq!(commit.origin, Origin::Exported);
        let git_id = hex::encode(commit.id.bytes());
        assert_eq!(git_ok(&sor, &["cat-file", "commit", &git_id]), commit.body);

        let (oplog, _) = OpLogFile::open_read_only(root.join(".sor/oplog")).unwrap();
        let saved = oplog
            .records()
            .last()
            .unwrap()
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        assert_eq!(saved.operation_type, op_type::SAVE);
        let view = View::decode(&store.get(&saved.outputs[0]).unwrap()).unwrap();
        assert_eq!(view.branch(b"main"), Some(&commit.revision));
        let operations_before = oplog.records().len();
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
        assert_eq!(git_text(&sor, &["rev-parse", "HEAD"]), git_id);
    }

    #[test]
    fn next_export_rebuilds_a_pruned_commit_after_undo() {
        let sor = Sor::new("export-pruned");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");
        let first = git_text(&sor, &["rev-parse", "HEAD"]);
        save(&sor, "second\n");
        let second = git_text(&sor, &["rev-parse", "HEAD"]);
        let body = git_ok(&sor, &["cat-file", "commit", &second]);
        assert_ne!(first, second);

        ok(sor_command(&sor, &["undo"]));
        assert_eq!(git_text(&sor, &["rev-parse", "HEAD"]), first);
        let undo_id = {
            let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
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
            &sor,
            &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
        );
        let missing = git(&sor, ["cat-file", "-e", &second]);
        assert!(!missing.status.success(), "git gc did not prune {second}");

        ok(sor_command(&sor, &["undo", "--op", &undo_id]));
        assert_eq!(git_text(&sor, &["rev-parse", "HEAD"]), second);
        assert_eq!(git_ok(&sor, &["cat-file", "commit", &second]), body);
        assert_eq!(git_ok(&sor, &["show", "HEAD:note.txt"]), b"second\n");
        git_ok(&sor, &["fsck", "--strict"]);
    }

    fn mapping_lines(sor: &Sor) -> Vec<String> {
        let out = ok(sor_command(sor, &["git", "mapping"]));
        assert!(out.stderr.is_empty(), "{out:?}");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn mapping_lists_a_commit_git_gc_pruned_after_undo() {
        let sor = Sor::new("mapping-pruned");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");
        let first = git_text(&sor, &["rev-parse", "HEAD"]);
        save(&sor, "second\n");
        let second = git_text(&sor, &["rev-parse", "HEAD"]);
        ok(sor_command(&sor, &["undo"]));
        git_ok(
            &sor,
            &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
        );
        assert!(!git(&sor, ["cat-file", "-e", &second]).status.success());

        let lines = mapping_lines(&sor);
        let mut sorted = lines.clone();
        sorted.sort();
        assert_eq!(lines, sorted, "sorted output");
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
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
        assert_eq!(git_text(&sor, &["rev-parse", "HEAD"]), first);
    }

    #[test]
    fn mapping_is_empty_without_colocated_git() {
        let sor = Sor::new("mapping-no-git");
        ok(sor_command(&sor, &["init", "--no-git"]));
        save(&sor, "first\n");
        assert!(mapping_lines(&sor).is_empty());
        assert!(!sor.work().join(".git").exists());
    }

    #[test]
    fn index_lock_leaves_pending_update_until_the_next_command() {
        let sor = Sor::new("export-index-lock");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");
        let index_path = sor.work().join(".git/index");
        let before = fs::read(&index_path).unwrap();
        let lock_path = sor.work().join(".git/index.lock");
        fs::write(&lock_path, "external Git lock\n").unwrap();
        let lock = fs::OpenOptions::new().write(true).open(&lock_path).unwrap();
        fs::write(sor.work().join("note.txt"), "second\n").unwrap();

        let start = Instant::now();
        let out = ok(sor_command(&sor, &["save", "-m", "second"]));
        assert!(
            start.elapsed() >= Duration::from_millis(1550),
            "index retries were skipped"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Git index update is pending"), "{stderr}");
        assert!(stderr.contains(".git/index.lock"), "{stderr}");
        let marker = sor.work().join(MARKER);
        assert!(fs::read_to_string(&marker)
            .unwrap()
            .lines()
            .any(|line| line == "index = pending"));
        assert_eq!(fs::read(&index_path).unwrap(), before);
        assert_eq!(git_ok(&sor, &["show", "HEAD:note.txt"]), b"second\n");
        assert_eq!(git_ok(&sor, &["show", ":note.txt"]), b"first\n");
        drop(lock);
        assert_eq!(fs::read(&lock_path).unwrap(), b"external Git lock\n");
        fs::remove_file(&lock_path).unwrap();

        ok(sor_command(&sor, &["git", "sync"]));
        assert!(!marker.exists());
        assert!(!lock_path.exists());
        assert_eq!(git_ok(&sor, &["show", ":note.txt"]), b"second\n");
        assert!(git_ok(&sor, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn second_sor_waits_for_the_repository_lock_during_export() {
        let sor = Sor::new("export-repo-lock");
        ok(sor_command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "only one writer\n").unwrap();
        let paused = PausedExport::start(&sor);
        for path in [".git/index.lock", ".git/refs/heads/main.lock"] {
            assert!(!sor.work().join(path).exists(), "Bridge wrote {path}");
        }

        let mut wait = sor_command(&sor, &["git", "sync"]);
        wait.env(LOCK_WAIT_ENV, "60000");
        let mut waiting = Running::start(wait);

        for wait_ms in [0, 250] {
            let mut probe = sor_command(&sor, &["git", "sync"]);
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
        assert!(!sor.work().join(MARKER).exists());
        assert_eq!(
            git_ok(&sor, &["show", "HEAD:note.txt"]),
            b"only one writer\n"
        );

        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(
            git_sync_ids(&index).len(),
            2,
            "init sync plus the single export"
        );
    }

    #[test]
    fn export_error_reports_git_failure_and_the_already_recorded_operation() {
        let sor = Sor::new("export-failure-status");
        let mut init = sor_command(&sor, &["init"]);
        init.env("GIT_DEFAULT_REF_FORMAT", "files");
        ok(init);
        let usage = sor_command(&sor, &["git", "sync", "--invalid"])
            .output()
            .unwrap();
        assert_eq!(usage.status.code(), Some(2), "{usage:?}");
        save(&sor, "before failure\n");
        let head = git_text(&sor, &["rev-parse", "HEAD"]);
        let syncs = {
            let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
            git_sync_ids(&OpIndex::open_read_only(&repo).unwrap().0)
        };
        let lock_path = sor.work().join(".git/refs/heads/main.lock");
        fs::write(lock_path, "external Git ref lock\n").unwrap();
        let out = sor_command(
            &sor,
            &["save", "--allow-empty", "-m", "recorded but not exported"],
        )
        .output()
        .unwrap();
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
        assert_eq!(stderr.lines().count(), 1, "unescaped Git stderr: {stderr}");
        assert_eq!(git_text(&sor, &["rev-parse", "HEAD"]), head);

        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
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
        let sor = Sor::new("export-missing-target-warning");
        struct ReleaseOnDrop(PathBuf);

        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                let _ = fs::write(&self.0, "release\n");
            }
        }

        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");
        let before = git_text(&sor, &["rev-parse", "refs/heads/main"]);
        fs::write(sor.work().join("note.txt"), "second\n").unwrap();
        let probe = GitProbe::new(&sor);
        let export_ready = sor.dir().join("missing-target-save-ready");
        let export_release = sor.dir().join("missing-target-save-release");
        let _release_on_drop = ReleaseOnDrop(export_release.clone());
        let mut command = probe.command(&sor, &["save", "-m", "paused export"]);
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

        let marker = sor.work().join(MARKER);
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
        let store = FsStore::new(sor.work().join(".sor"), HashAlgorithm::Sha384);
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

        let ready = sor.dir().join("missing-target-ref-transaction-ready");
        let release = sor.dir().join("missing-target-release-ref-transaction");
        let mut command = probe.command(&sor, &["git", "sync"]);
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
        assert_eq!(git_text(&sor, &["rev-parse", "refs/heads/main"]), before);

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
        let sor = Sor::new("export-head-drift-warning");
        ok(sor_command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "first\n").unwrap();
        let mut paused = PausedExport::start(&sor);
        drop(paused.child.take());
        git_ok(&sor, &["symbolic-ref", "HEAD", "refs/heads/topic"]);

        let out = ok(sor_command(&sor, &["git", "sync"]));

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
        let sor = Sor::new("export-legacy-drift-warning");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");
        fs::write(sor.work().join("note.txt"), "second\n").unwrap();
        let mut paused = PausedExport::start(&sor);
        drop(paused.child.take());

        let marker = sor.work().join(MARKER);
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
            &sor,
            &["commit", "-q", "--allow-empty", "-m", "made in Git"],
        );
        let moved = git_text(&sor, &["rev-parse", "refs/heads/main"]);

        let out = ok(sor_command(&sor, &["git", "sync"]));

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "left refs/heads/main unchanged during export recovery: it changed in Git"
            ),
            "{stderr}"
        );
        assert_eq!(git_text(&sor, &["rev-parse", "refs/heads/main"]), moved);
        assert!(!marker.exists());
    }

    fn loose_object_exists(sor: &Sor, hex_id: &str) -> bool {
        let (shard, name) = hex_id.split_at(2);
        sor.work()
            .join(".git/objects")
            .join(shard)
            .join(name)
            .is_file()
    }

    #[test]
    fn consecutive_clean_saves_skip_git_write_tree() {
        let sor = Sor::new("export-index-cache-clean");
        let probe = GitProbe::new(&sor);
        ok(probe.command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "first\n").unwrap();
        ok(probe.command(&sor, &["save", "-m", "first"]));
        assert!(sor.work().join(".sor/git/last-index-state").is_file());
        probe.clear();

        fs::write(sor.work().join("note.txt"), "second\n").unwrap();
        ok(probe.command(&sor, &["save", "-m", "second"]));
        let starts = probe.starts();
        assert!(
            !starts.lines().any(|verb| verb == "write-tree"),
            "a clean consecutive save spawned write-tree: {starts}"
        );
    }

    #[test]
    fn git_add_invalidates_the_index_cache_and_is_rescued() {
        let sor = Sor::new("export-index-cache-rescue");
        let probe = GitProbe::new(&sor);
        ok(probe.command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "first\n").unwrap();
        ok(probe.command(&sor, &["save", "-m", "first"]));
        probe.clear();

        fs::write(sor.work().join("note.txt"), "staged\n").unwrap();
        git_ok(&sor, &["add", "note.txt"]);
        fs::write(sor.work().join("note.txt"), "unstaged\n").unwrap();
        let save_out = ok(probe.command(&sor, &["save", "-m", "after staging"]));
        let save_stdout = String::from_utf8_lossy(&save_out.stdout);
        let starts = probe.starts();
        assert!(
            starts.lines().any(|verb| verb == "write-tree"),
            "the mutated index did not refresh the staged-tree capture: {starts}"
        );
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let rescues: Vec<_> = index
            .ops()
            .iter()
            .filter(|op| op.op_type == op_type::RESCUE)
            .collect();
        assert_eq!(rescues.len(), 1);
        let rescue_rev = rescues[0].created.first().unwrap();
        let rescue_change =
            pqvcs_kernel::history::Change::decode(&repo.store().get(rescue_rev).unwrap()).unwrap();
        assert_eq!(
            rescue_change.description,
            pqvcs_cli::git::sync::GIT_INDEX_RESCUE_DESCRIPTION
        );
        let prefix: String = rescue_change.id.render().chars().take(8).collect();
        assert!(
            save_stdout.contains(&format!(
                "rescued 1 file into {prefix}; restore with: ord restore --from {prefix} <path>"
            )),
            "expected Git index rescue summary in stdout: {save_stdout}"
        );
        drop(repo);

        // A follow-up sync must not duplicate the rescue output.
        let sync_out = ok(sor_command(&sor, &["git", "sync"]));
        let sync_stdout = String::from_utf8_lossy(&sync_out.stdout);
        assert!(
            !sync_stdout.contains("rescued "),
            "unexpected duplicate rescue output on follow-up sync: {sync_stdout}"
        );
    }

    #[test]
    fn git_index_rescue_pluralizes_multiple_staged_files() {
        let sor = Sor::new("export-index-rescue-plural");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");

        fs::write(sor.work().join("one.txt"), "staged one\n").unwrap();
        fs::write(sor.work().join("two.txt"), "staged two\n").unwrap();
        git_ok(&sor, &["add", "one.txt", "two.txt"]);
        fs::write(sor.work().join("one.txt"), "work one\n").unwrap();
        fs::write(sor.work().join("two.txt"), "work two\n").unwrap();

        let save_out = ok(sor_command(&sor, &["save", "-m", "after two staged"]));
        let save_stdout = String::from_utf8_lossy(&save_out.stdout);
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let rescue_op = index
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::RESCUE)
            .expect("expected rescue operation");
        let rescue_change = pqvcs_kernel::history::Change::decode(
            &repo
                .store()
                .get(rescue_op.created.first().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rescue_change.description,
            pqvcs_cli::git::sync::GIT_INDEX_RESCUE_DESCRIPTION
        );
        let prefix: String = rescue_change.id.render().chars().take(8).collect();
        assert!(
            save_stdout.contains(&format!(
                "rescued 2 files into {prefix}; restore with: ord restore --from {prefix} <path>"
            )),
            "expected plural Git index rescue summary in stdout: {save_stdout}"
        );
        drop(repo);

        ok(sor_command(&sor, &["verify"]));
    }

    #[test]
    fn packed_mapped_commits_still_resolve_without_being_rehydrated() {
        let sor = Sor::new("export-packed-mapped-commit");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "first\n");
        let first = git_text(&sor, &["rev-parse", "HEAD"]);
        git_ok(&sor, &["gc", "--prune=now"]);
        assert!(
            !loose_object_exists(&sor, &first),
            "git gc left the first commit loose"
        );

        save(&sor, "second\n");
        let second = git_text(&sor, &["rev-parse", "HEAD"]);
        assert_eq!(git_text(&sor, &["rev-parse", "HEAD^"]), first);
        assert!(
            !loose_object_exists(&sor, &first),
            "the packed parent commit was unnecessarily rehydrated"
        );
        assert!(loose_object_exists(&sor, &second));
        git_ok(&sor, &["fsck", "--strict"]);
    }

    #[test]
    fn no_change_on_the_files_ref_store_starts_no_git_child() {
        let sor = Sor::new("export-no-change");
        init_git(&sor, "false");
        let probe = GitProbe::new(&sor);
        ok(probe.command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "packed tip\n").unwrap();
        ok(probe.command(&sor, &["save", "-m", "packed tip"]));
        assert!(probe.starts().lines().any(|verb| verb == "update-ref"));
        git_ok(&sor, &["pack-refs", "--all"]);
        assert!(sor.work().join(".git/packed-refs").is_file());
        assert!(!sor.work().join(".git/refs/heads/main").exists());
        let oplog = sor.work().join(".sor/oplog");
        let before = fs::read(&oplog).unwrap();
        probe.clear();

        ok(probe.command(&sor, &["status"]));
        assert_eq!(
            probe.starts(),
            "",
            "status started Git on the no-change path"
        );
        assert_eq!(fs::read(&oplog).unwrap(), before);
    }
}
