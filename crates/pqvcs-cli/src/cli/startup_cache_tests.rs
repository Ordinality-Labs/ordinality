use std::fs;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{local_preferences_path, PrefKey};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use super::{load_ui_preferences, run_in_process};
use crate::commands::config::{self, ConfigCommand, ConfigGetArgs, ConfigSetArgs};
use crate::commands::OutputBuffer;

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        use pqvcs_kernel::clock::Clock;
        let base = std::env::temp_dir().join(format!(
            "ord-startup-cache-{tag}-{}-{}",
            std::process::id(),
            pqvcs_kernel::clock::SystemClock.now()
        ));
        fs::create_dir_all(&base).unwrap();
        Self(base)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn load_ui_preferences_caches_context_and_preserves_corrupt_pref_fallback() {
    let dir = TempDir::new("corrupt");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    // Valid preferences are cached onto the returned RunContext.
    fs::write(local_preferences_path(&repo_dir), "diff.context = 7\n").unwrap();
    let startup = load_ui_preferences(Some(&repo_root), &[], None);
    let ctx = startup.resolved_ctx.expect("resolved_ctx should be cached");
    assert_eq!(
        ctx.discover_repo_dir().unwrap().as_deref(),
        Some(repo_dir.as_path())
    );
    let prefs = ctx.layered_preferences(Some(&repo_dir)).unwrap();
    assert_eq!(
        prefs.configured_get(&PrefKey::DiffContext).map(|(v, _)| v),
        Some("7")
    );

    // Corrupt preferences fall back to default UI prefs during startup,
    // while leaving cached preferences unset so explicit commands surface the error.
    fs::write(
        local_preferences_path(&repo_dir),
        "corrupt line without equals\n",
    )
    .unwrap();
    let startup_bad = load_ui_preferences(Some(&repo_root), &[], None);
    let ctx_bad = startup_bad
        .resolved_ctx
        .expect("resolved_ctx should still be returned");
    assert!(ctx_bad.layered_preferences(Some(&repo_dir)).is_err());

    let list_out = run_in_process(&repo_root, ["config", "list"]);
    assert_ne!(
        list_out.exit_code, 0,
        "ord config list must surface parse error"
    );
}

#[test]
fn completions_bash_succeeds_outside_and_inside_repo_with_corrupt_prefs() {
    let dir = TempDir::new("completions");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    // Outside a repository.
    let outside = dir.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let out_outside = run_in_process(&outside, ["completions", "bash"]);
    assert_eq!(out_outside.exit_code, 0);
    assert!(!out_outside.stdout.is_empty());

    // Inside a repository with corrupt local preferences.
    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(local_preferences_path(repo.dir()), "not valid\n").unwrap();
    drop(repo);

    let out_inside = run_in_process(&repo_root, ["completions", "bash"]);
    assert_eq!(out_inside.exit_code, 0);
    assert_eq!(out_inside.stdout, out_outside.stdout);
}

#[test]
fn config_set_invalidates_cached_preferences_on_reused_run_context() {
    let dir = TempDir::new("config-set");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(local_preferences_path(repo.dir()), "diff.context = 3\n").unwrap();
    drop(repo);

    let startup = load_ui_preferences(Some(&repo_root), &[], None);
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = startup
        .resolved_ctx
        .unwrap()
        .with_output_buffers(stdout.clone(), stderr);

    config::config(
        &ConfigCommand::Set(ConfigSetArgs {
            key: "diff.context".to_owned(),
            value: "8".to_owned(),
            global: false,
            local: true,
        }),
        &ctx,
    )
    .unwrap();
    let _ = stdout.take_bytes();

    config::config(
        &ConfigCommand::Get(ConfigGetArgs {
            key: "diff.context".to_owned(),
            global: false,
            local: false,
        }),
        &ctx,
    )
    .unwrap();
    let out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert_eq!(out.trim(), "8");
}
