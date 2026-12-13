//! Small end-to-end smoke tests kept in the signature-dependent test lane.
//!
//! The Git and undo suites no longer rerun under `--no-default-features`:
//! their assertions are about the bridge, not about the active signature
//! backend. These few tests keep proving that the interim backend still signs,
//! verifies, delegates and exports through the real `ord` binary.

use std::fs;
use std::process::Output;

use crate::cli_git_colocate::{git_ok, ok, sor_command};
use crate::common::Sor;
use crate::git_common::init_git;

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
    use std::ffi::OsString;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::record::op_type;

    use super::*;

    fn init_no_git(sor: &Sor) {
        success(sor.run(["init", "--no-git"]));
    }

    #[test]
    fn init_creates_a_repository_and_device_key() {
        let sor = Sor::new("backend-smoke-init");
        success(sor.run(["init", "--no-git"]));

        assert!(sor.work().join(".sor/config").is_file());
        assert!(sor.work().join(".sor/oplog").is_file());
        assert!(sor.key_dir().read_dir().unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("device-key-")));
    }

    #[test]
    fn save_records_the_working_copy() {
        let sor = Sor::new("backend-smoke-save");
        init_no_git(&sor);
        fs::write(sor.work().join("note.txt"), "backend smoke\n").unwrap();

        success(sor.run(["save", "-m", "backend smoke save"]));

        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert!(index.ops().iter().any(|op| op.op_type == op_type::SAVE));
    }

    #[test]
    fn verify_accepts_a_saved_history() {
        let sor = Sor::new("backend-smoke-verify");
        init_no_git(&sor);
        fs::write(sor.work().join("note.txt"), "verified\n").unwrap();
        success(sor.run(["save", "-m", "verify me"]));

        success(sor.run(["verify"]));
    }

    /// The child `ord agent` runs. It is ignored in the test binary itself;
    /// the agent invokes it explicitly with `--ignored`.
    #[test]
    #[ignore]
    fn agent_child_helper() {
        if std::env::var_os("ORD_BACKEND_SMOKE_CHILD").is_none() {
            return;
        }
        let work = std::env::var_os("ORD_BACKEND_SMOKE_WORK").unwrap();
        fs::write(
            std::path::Path::new(&work).join("agent.txt"),
            "written by the agent\n",
        )
        .unwrap();
    }

    #[test]
    fn agent_runs_a_child_and_closes_the_run() {
        let sor = Sor::new("backend-smoke-agent");
        init_no_git(&sor);

        let helper = std::env::current_exe().unwrap();
        let mut args: Vec<OsString> = ["agent", "--name", "backend-smoke", "--hours", "1", "--"]
            .into_iter()
            .map(OsString::from)
            .collect();
        args.push(helper.into_os_string());
        for arg in [
            "cli_backend_smoke::backend_tests::agent_child_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ] {
            args.push(OsString::from(arg));
        }
        let mut command = sor.command(args);
        command
            .env("ORD_BACKEND_SMOKE_CHILD", "1")
            .env("ORD_BACKEND_SMOKE_WORK", sor.work());
        success(command.output().unwrap());

        assert_eq!(
            fs::read(sor.work().join("agent.txt")).unwrap(),
            b"written by the agent\n"
        );
        success(sor.run(["verify"]));
    }

    #[test]
    fn git_sync_exports_a_save() {
        let sor = Sor::new("backend-smoke-git");
        init_git(&sor, "false");
        ok(sor_command(&sor, &["init"]));
        fs::write(sor.work().join("note.txt"), "exported by smoke\n").unwrap();
        ok(sor_command(&sor, &["save", "-m", "export smoke"]));

        ok(sor_command(&sor, &["git", "sync"]));

        assert_eq!(
            git_ok(&sor, &["show", "HEAD:note.txt"]),
            b"exported by smoke\n"
        );
    }
}
