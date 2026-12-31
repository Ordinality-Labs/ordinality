use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::test_env::EnvGuard;

use super::Git;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-git-config-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_helpers_reject_nonexistent_ord_git() {
    let dir = TempDir::new("bad-ord-git");
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", "/nonexistent/git-binary-that-must-fail");

    let err = Git::require_executable().unwrap_err();
    assert!(
        matches!(err, CliError::Git { ref command, status: None, .. } if command == "git"),
        "expected Git unavailability error, got {err:?}"
    );

    let get_err = Git::config_get(&dir.0, false, "user.email").unwrap_err();
    assert!(
        matches!(get_err, CliError::Git { ref command, status: None, .. } if command == "git"),
        "expected Git unavailability error, got {get_err:?}"
    );

    let set_err = Git::config_set(&dir.0, false, "user.email", "a@b.test").unwrap_err();
    assert!(
        matches!(set_err, CliError::Git { ref command, status: None, .. } if command == "git"),
        "expected Git unavailability error, got {set_err:?}"
    );
}

#[test]
fn config_get_and_set_round_trip_local_and_global_with_env_scrubbing() {
    let dir = TempDir::new("round-trip");
    let repo = dir.0.join("repo");
    let home = dir.0.join("home");
    let poisoned_global = dir.0.join("poisoned.gitconfig");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(&poisoned_global, "[user]\n\temail = poisoned@evil.test\n").unwrap();

    let init = Command::new("git")
        .current_dir(&repo)
        .args(["init", "-b", "main"])
        .output()
        .expect("git init");
    assert!(init.status.success());

    // Thread-local HOME/USERPROFILE + poisoned GIT_CONFIG_GLOBAL (which must be scrubbed).
    let mut env = EnvGuard::new();
    env.set("HOME", &home);
    env.set("USERPROFILE", &home);
    env.remove("XDG_CONFIG_HOME");
    env.set("GIT_CONFIG_GLOBAL", &poisoned_global);

    assert_eq!(Git::config_get(&repo, true, "user.email").unwrap(), None);
    Git::config_set(&repo, true, "user.email", "global@example.test").unwrap();
    assert_eq!(
        Git::config_get(&repo, true, "user.email")
            .unwrap()
            .as_deref(),
        Some("global@example.test")
    );

    Git::config_set(&repo, false, "user.email", "local@example.test").unwrap();
    assert_eq!(
        Git::config_get(&repo, false, "user.email")
            .unwrap()
            .as_deref(),
        Some("local@example.test")
    );
}
