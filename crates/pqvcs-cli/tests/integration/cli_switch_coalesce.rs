//! Regression tests for coalesced colocated Git export and equal-tree skip
//! in `ord switch`.

#[cfg(all(debug_assertions, target_os = "linux"))]
mod linux_syncfs_barriers {
    use std::fs;
    use std::process::Command;

    use crate::in_process_runner::ok_ord_in_process;
    use pqvcs_cli::head::{self, LocalHead};
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_cli_test_support::git::{colocated_repo, git_text};
    use pqvcs_cli_test_support::OrdHarness;

    fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        head::read(&repo).unwrap()
    }

    fn strace_syncfs_count(ord: &OrdHarness, args: &[&str]) -> Option<usize> {
        let out = Command::new("strace")
            .arg("-f")
            .arg("-e")
            .arg("trace=syncfs")
            .arg("--")
            .arg(pqvcs_cli_test_support::binary())
            .args(args)
            .current_dir(ord.work())
            .env("PQVCS_KEY_DIR", ord.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
            .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY")
            .output()
            .ok()?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("Operation not permitted")
            || stderr.contains("ptrace")
            || !out.status.success()
        {
            return None;
        }
        Some(stderr.lines().filter(|l| l.contains("syncfs(")).count())
    }

    #[test]
    fn colocated_switch_coalesces_git_export_and_equal_tree_barriers() {
        let ord = colocated_repo("switch-coalesce-barriers");
        for i in 1..=5 {
            fs::write(ord.work().join(format!("f{i}.txt")), format!("v1-{i}\n")).unwrap();
        }
        ok_ord_in_process(&ord, &["save", "-m", "base"]);

        // 1. Equal-tree colocated switch (`ord switch -c b2`): must skip checkout
        //    and emit at most 3 syncfs barriers total (two-phase Barrier 1 + Barrier 2).
        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_cli_core::oplog_syncfs_hook::reset();
        ok_ord_in_process(&ord, &["switch", "-c", "b2"]);
        let kernel = pqvcs_kernel_store::fs::syncfs_hook::take_count();
        let oplog = pqvcs_cli_core::oplog_syncfs_hook::take_count();
        assert!(
            kernel <= 2 && oplog <= 1,
            "equal-tree colocated switch emitted unexpected barrier counts: kernel={kernel} oplog={oplog}"
        );
        assert_eq!(git_text(&ord, &["rev-parse", "--abbrev-ref", "HEAD"]), "b2");
        assert_eq!(git_text(&ord, &["status", "--short"]), "");
        assert_eq!(
            read_local_head(&ord),
            Some(LocalHead::Attached(b"b2".to_vec()))
        );

        // 2. File-changing colocated switch (`ord switch main`): must coalesce
        //    Git export into two-phase Barrier 1 and Barrier 3 and emit at most
        //    2 kernel + 1 oplog in-process syncfs barriers.
        for i in 1..=5 {
            fs::write(ord.work().join(format!("f{i}.txt")), format!("v2-{i}\n")).unwrap();
        }
        ok_ord_in_process(&ord, &["save", "-m", "branch edits"]);

        pqvcs_kernel_store::fs::syncfs_hook::reset();
        pqvcs_cli_core::oplog_syncfs_hook::reset();
        ok_ord_in_process(&ord, &["switch", "main"]);
        let kernel = pqvcs_kernel_store::fs::syncfs_hook::take_count();
        let oplog = pqvcs_cli_core::oplog_syncfs_hook::take_count();
        assert!(
            kernel <= 2 && oplog <= 1,
            "file-changing colocated switch emitted unexpected kernel/oplog barriers: kernel={kernel} oplog={oplog}"
        );

        assert_eq!(
            git_text(&ord, &["rev-parse", "--abbrev-ref", "HEAD"]),
            "main"
        );
        assert_eq!(git_text(&ord, &["status", "--short"]), "");
        for i in 1..=5 {
            assert_eq!(
                fs::read_to_string(ord.work().join(format!("f{i}.txt"))).unwrap(),
                format!("v1-{i}\n")
            );
        }
        assert_eq!(
            read_local_head(&ord),
            Some(LocalHead::Attached(b"main".to_vec()))
        );
    }

    #[test]
    #[ignore = "opt-in OS-level strace syncfs check; run with -- --ignored"]
    fn colocated_switch_coalesces_syncfs_barriers_strace() {
        let ord = colocated_repo("switch-coalesce-barriers-strace");
        for i in 1..=5 {
            fs::write(ord.work().join(format!("f{i}.txt")), format!("v1-{i}\n")).unwrap();
        }
        ok_ord_in_process(&ord, &["save", "-m", "base"]);

        if let Some(count) = strace_syncfs_count(&ord, &["switch", "-c", "b3"]) {
            assert!(
                count <= 3,
                "equal-tree colocated `ord switch -c b3` emitted {count} syncfs barriers (expected <= 3)"
            );
            assert_eq!(git_text(&ord, &["rev-parse", "--abbrev-ref", "HEAD"]), "b3");
        }

        for i in 1..=5 {
            fs::write(ord.work().join(format!("f{i}.txt")), format!("v2-{i}\n")).unwrap();
        }
        ok_ord_in_process(&ord, &["save", "-m", "branch edits"]);

        if let Some(count) = strace_syncfs_count(&ord, &["switch", "main"]) {
            assert!(
                count <= 4,
                "file-changing colocated `ord switch main` emitted {count} syncfs barriers (expected <= 4)"
            );
        }
    }
}
