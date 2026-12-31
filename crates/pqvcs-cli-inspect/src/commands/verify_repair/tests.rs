use std::io;
use std::path::PathBuf;

use super::super::local_metadata::{LocalMetadataFailure, LocalMetadataReport};
use super::local_metadata::local_metadata_repair_prompt;
use super::{run_repair_confirmation, CliError, RunContext};

struct PanicReader;

impl io::Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("verify --repair must not read stdin when non-interactive");
    }
}

impl io::BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("verify --repair must not read stdin when non-interactive");
    }

    fn consume(&mut self, _amt: usize) {}
}

#[test]
fn repair_confirmation_blocks_prompt_when_non_interactive_env_or_agent_run() {
    let mut env = crate::env::EnvGuard::new();
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_RUN_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_KEY_VAR);

    let base_ctx = RunContext::without_directory(crate::term::Presentation::plain());
    let mut out = Vec::new();

    // 1. --non-interactive returns NeedsYes without reading stdin even on a TTY.
    let err = run_repair_confirmation(
        &base_ctx.clone().with_non_interactive(true),
        false,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(out.is_empty());

    // 2. ORD_NON_INTERACTIVE=1 returns NeedsYes without reading stdin.
    env.set(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR, "1");
    let err = run_repair_confirmation(
        &base_ctx,
        false,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 3. Empty ORD_NON_INTERACTIVE="" is treated as unset and prompts on a TTY.
    env.set(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR, "");
    let mut yes_input = io::Cursor::new(b"y\n".to_vec());
    assert!(run_repair_confirmation(
        &base_ctx,
        false,
        true,
        "Proceed? [y/N] ",
        &mut yes_input,
        &mut out,
    )
    .unwrap());
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);

    // 4. Active agent run returns NeedsYes without reading stdin.
    let agent_ctx = base_ctx.clone().with_agent_credentials(
        pqvcs_cli_core::keys::AgentCredentials::from_str_pair("00112233", "secret-key"),
    );
    let err = run_repair_confirmation(
        &agent_ctx,
        false,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 5. --yes bypasses confirmation even when non-interactive.
    assert!(run_repair_confirmation(
        &base_ctx.with_non_interactive(true),
        true,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap());
}

#[test]
fn local_metadata_repair_prompt_warns_for_corrupt_rebase_state() {
    let report = LocalMetadataReport {
        rebase_state_corrupt: Some(LocalMetadataFailure {
            path: PathBuf::from(".ord/rebase-state"),
            reason: "corrupt rebase-state: missing schema header".to_owned(),
            display: "corrupt local metadata .ord/rebase-state: corrupt rebase-state: missing schema header".to_owned(),
        }),
        ..LocalMetadataReport::default()
    };
    let prompt = local_metadata_repair_prompt(&report);
    assert!(prompt.contains(".ord/rebase-state"), "{prompt}");
    assert!(
        prompt.contains("cannot restore the pre-rebase view automatically"),
        "{prompt}"
    );
    assert!(prompt.contains("ord status"), "{prompt}");
}

#[cfg(all(debug_assertions, target_os = "linux"))]
mod backup_syncfs_tests {
    use std::fs;
    use std::path::PathBuf;

    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::super::{backup_dot_ord, RepairBackupScope};
    use crate::error::CliError;
    use crate::repo::{dir_flush_log, syncfs_hook, Repo};

    fn init_backup_fixture(label: &str) -> (PathBuf, Repo) {
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = crate::test_tmp::temp_root().join(format!(
            "ord-verify-repair-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let nested_dir = repo.dir().join("objects").join("ab").join("cd");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(nested_dir.join("obj1"), b"payload-1").unwrap();
        fs::write(nested_dir.join("obj2"), b"payload-2").unwrap();
        (root, repo)
    }

    #[test]
    fn backup_dot_ord_uses_single_syncfs_barrier_on_linux_fast_path() {
        let (root, repo) = init_backup_fixture("backup-syncfs-fast");
        let _ = dir_flush_log::take();
        syncfs_hook::reset();

        let backup_dir = backup_dot_ord(&repo, RepairBackupScope::SharedAndWorkspace).unwrap();

        assert_eq!(syncfs_hook::take_count(), 1);
        let flushed = dir_flush_log::take();
        assert!(
            flushed.is_empty(),
            "expected zero dir_flush_log entries on Linux syncfs fast path, got {flushed:?}"
        );
        assert_eq!(
            fs::read(backup_dir.join("objects/ab/cd/obj1")).unwrap(),
            b"payload-1"
        );
        assert_eq!(
            fs::read(backup_dir.join("objects/ab/cd/obj2")).unwrap(),
            b"payload-2"
        );
        assert!(!backup_dir.join("lock").exists());
        assert!(!backup_dir.join("backups").exists());

        drop(repo);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn backup_dot_ord_falls_back_to_per_entry_flushes_on_enosys_and_eperm() {
        let (root, repo) = init_backup_fixture("backup-syncfs-fallback");

        for errno in [syncfs_hook::ENOSYS, syncfs_hook::EPERM] {
            let _ = dir_flush_log::take();
            syncfs_hook::fail_with_errno(errno);

            let backup_dir = backup_dot_ord(&repo, RepairBackupScope::SharedAndWorkspace).unwrap();

            assert_eq!(syncfs_hook::take_count(), 1, "errno={errno}");
            let flushed = dir_flush_log::take();

            let nested_cd = backup_dir.join("objects").join("ab").join("cd");
            let nested_ab = backup_dir.join("objects").join("ab");
            let objects_dir = backup_dir.join("objects");
            let backups_root = repo.workspace_dir().join("backups");
            let target_ord_dir = repo.workspace_dir().to_path_buf();

            for expected in [
                &nested_cd,
                &nested_ab,
                &objects_dir,
                &backup_dir,
                &backups_root,
                &target_ord_dir,
            ] {
                assert!(
                    flushed.contains(expected),
                    "errno={errno}: expected {} in dir_flush_log, got {flushed:?}",
                    expected.display()
                );
            }

            let pos_cd = flushed.iter().position(|p| p == &nested_cd).unwrap();
            let pos_ab = flushed.iter().position(|p| p == &nested_ab).unwrap();
            let pos_objects = flushed.iter().position(|p| p == &objects_dir).unwrap();
            let pos_backup = flushed.iter().position(|p| p == &backup_dir).unwrap();
            let pos_backups_root = flushed.iter().position(|p| p == &backups_root).unwrap();
            let pos_target = flushed.iter().position(|p| p == &target_ord_dir).unwrap();
            assert!(
                pos_cd < pos_ab
                    && pos_ab < pos_objects
                    && pos_objects < pos_backup
                    && pos_backup < pos_backups_root
                    && pos_backups_root < pos_target,
                "errno={errno}: expected bottom-up flush order, got {flushed:?}"
            );
        }

        drop(repo);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn backup_dot_ord_propagates_real_syncfs_io_errors() {
        let (root, repo) = init_backup_fixture("backup-syncfs-eio");
        let _ = dir_flush_log::take();
        syncfs_hook::fail_with_errno(syncfs_hook::EIO);

        let err = backup_dot_ord(&repo, RepairBackupScope::SharedAndWorkspace).unwrap_err();
        assert!(matches!(err, CliError::Io { .. }), "{err:?}");
        assert_eq!(syncfs_hook::take_count(), 1);
        let flushed = dir_flush_log::take();
        assert!(
            flushed.is_empty(),
            "real syncfs I/O error must not fall back to dir flushes, got {flushed:?}"
        );

        drop(repo);
        let _ = fs::remove_dir_all(root);
    }
}
