//! Small end-to-end smoke tests kept in the signature-dependent test lane.
//!
//! The Git and undo suites no longer rerun under `--no-default-features`:
//! their assertions are about the bridge, not about the active signature
//! backend. These few tests keep proving that the interim backend still signs,
//! verifies, delegates and exports, while retaining one real `ord` binary smoke
//! check for executable coverage.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::process::Output;

use pqvcs_cli_test_support::git::{git_ok, init_git};
use pqvcs_cli_test_support::OrdHarness;

fn success(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

mod backend_tests {
    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_cli_agent::commands::agent::test_hook::{AgentChildGuard, AgentChildOutcome};
    use pqvcs_kernel::record::op_type;

    use super::*;

    fn init_no_git(ord: &OrdHarness) {
        success(ord.run_in_process(["init", "--no-git"]));
    }

    #[test]
    fn init_creates_a_repository_and_device_key() {
        let ord = OrdHarness::new("backend-smoke-init");
        // Keep one real `ord` binary smoke invocation for `--no-default-features` executable coverage.
        success(ord.run(["init", "--no-git"]));

        assert!(ord.work().join(".ord/config").is_file());
        assert!(ord.work().join(".ord/oplog").is_file());
        assert!(ord.key_dir().read_dir().unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("device-key-")));
    }

    #[test]
    fn save_records_the_working_copy() {
        let ord = OrdHarness::shared("backend-smoke-save");
        init_no_git(&ord);
        fs::write(ord.work().join("note.txt"), "backend smoke\n").unwrap();

        success(ord.run_in_process(["save", "-m", "backend smoke save"]));

        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert!(index.ops().iter().any(|op| op.op_type == op_type::SAVE));
    }

    #[test]
    fn verify_accepts_a_saved_history() {
        let ord = OrdHarness::shared("backend-smoke-verify");
        init_no_git(&ord);
        fs::write(ord.work().join("note.txt"), "verified\n").unwrap();
        success(ord.run_in_process(["save", "-m", "verify me"]));

        success(ord.run_in_process(["verify"]));
    }

    #[test]
    fn agent_runs_a_child_and_closes_the_run() {
        let ord = OrdHarness::shared("backend-smoke-agent");
        init_no_git(&ord);

        let _guard = AgentChildGuard::install(|ctx| {
            fs::write(ctx.work_dir.join("agent.txt"), "written by the agent\n").unwrap();
            AgentChildOutcome::exit(0)
        });
        success(ord.run_in_process([
            "agent",
            "--name",
            "backend-smoke",
            "--hours",
            "1",
            "--",
            "in-process-smoke-child",
        ]));

        assert_eq!(
            fs::read(ord.work().join("agent.txt")).unwrap(),
            b"written by the agent\n"
        );
        success(ord.run_in_process(["verify"]));
    }

    #[test]
    fn git_sync_exports_a_save() {
        let ord = OrdHarness::shared("backend-smoke-git");
        init_git(&ord, "false");
        success(ord.run_in_process(["init"]));
        fs::write(ord.work().join("note.txt"), "exported by smoke\n").unwrap();
        success(ord.run_in_process(["save", "-m", "export smoke"]));

        success(ord.run_in_process(["git", "sync"]));

        assert_eq!(
            git_ok(&ord, &["show", "HEAD:note.txt"]),
            b"exported by smoke\n"
        );
    }
}
