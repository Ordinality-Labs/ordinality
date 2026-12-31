use std::ffi::OsString;
use std::fs;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{global_preferences_path, local_preferences_path, PrefKey};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use super::{expand_cli_aliases_with_state, load_ui_preferences, run_in_process, StartupState};
use crate::commands::config::{self, ConfigCommand, ConfigGetArgs, ConfigListArgs};
use crate::commands::OutputBuffer;
use crate::term::ColorChoice;

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        use pqvcs_kernel::clock::Clock;
        let base = std::env::temp_dir().join(format!(
            "ord-startup-scope-{tag}-{}-{}",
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
fn config_list_and_get_reuse_cached_global_and_local_preferences_and_surface_errors() {
    let dir = TempDir::new("cache-reuse-layers");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let global_path = global_preferences_path().unwrap();
    fs::write(
        &global_path,
        "user.name = Cached Global\nalias.gl = config list --global\n",
    )
    .unwrap();

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);
    fs::write(local_preferences_path(&repo_dir), "diff.context = 5\n").unwrap();

    // Global cache reuse: mutate disk after startup caching; list/get must use cache.
    let mut global_state = StartupState::new(None);
    let global_startup = global_state.load_global_ui_preferences_without_directory();
    fs::write(&global_path, "user.name = Mutated Global\n").unwrap();
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let global_ctx = global_startup
        .resolved_ctx
        .unwrap()
        .with_output_buffers(stdout.clone(), stderr.clone());
    config::config(
        &ConfigCommand::List(ConfigListArgs {
            global: true,
            local: false,
            when_path: None,
            when_remote: None,
        }),
        &global_ctx,
    )
    .unwrap();
    assert!(String::from_utf8(stdout.take_bytes())
        .unwrap()
        .contains("Cached Global"));
    config::config(
        &ConfigCommand::Get(ConfigGetArgs {
            key: "user.name".to_owned(),
            global: true,
            local: false,
            when_path: None,
            when_remote: None,
        }),
        &global_ctx,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(stdout.take_bytes()).unwrap().trim(),
        "Cached Global"
    );

    // Alias-cached global layer reuse without re-reading disk.
    fs::write(
        &global_path,
        "user.name = Alias Global\nui.color = always\nalias.gl = config list --global\n",
    )
    .unwrap();
    let mut alias_state = StartupState::new(Some(&repo_root));
    let expanded = expand_cli_aliases_with_state(
        &mut alias_state,
        vec![OsString::from("ord"), OsString::from("gl")],
    )
    .unwrap();
    assert_eq!(
        expanded,
        ["ord", "config", "list", "--global"].map(OsString::from)
    );
    fs::write(&global_path, "user.name = Disk After Alias\n").unwrap();
    let alias_startup = alias_state.load_global_ui_preferences_without_directory();
    assert_eq!(alias_startup.ui_prefs.color, Some(ColorChoice::Always));
    assert_eq!(
        alias_startup
            .resolved_ctx
            .unwrap()
            .cached_global_preferences()
            .and_then(|p| p.get(&PrefKey::UserName).map(str::to_owned)),
        Some("Alias Global".to_owned())
    );

    // Local cache reuse: mutate disk after startup caching; list/get must use cache.
    let local_startup = load_ui_preferences(Some(&repo_root), &[], None);
    let local_ctx = local_startup
        .resolved_ctx
        .unwrap()
        .with_output_buffers(stdout.clone(), stderr);
    assert!(local_ctx.cached_local_preferences(&repo_dir).is_some());
    fs::write(local_preferences_path(&repo_dir), "diff.context = 9\n").unwrap();
    config::config(
        &ConfigCommand::List(ConfigListArgs {
            global: false,
            local: true,
            when_path: None,
            when_remote: None,
        }),
        &local_ctx,
    )
    .unwrap();
    assert!(String::from_utf8(stdout.take_bytes())
        .unwrap()
        .contains("diff.context = 5"));
    config::config(
        &ConfigCommand::Get(ConfigGetArgs {
            key: "diff.context".to_owned(),
            global: false,
            local: true,
            when_path: None,
            when_remote: None,
        }),
        &local_ctx,
    )
    .unwrap();
    assert_eq!(String::from_utf8(stdout.take_bytes()).unwrap().trim(), "5");

    // Corrupt target preference files still surface errors on cache miss.
    fs::write(&global_path, "corrupt global line\n").unwrap();
    let mut bad_global_state = StartupState::new(None);
    let bad_global_startup = bad_global_state.load_global_ui_preferences_without_directory();
    assert!(bad_global_startup
        .resolved_ctx
        .unwrap()
        .cached_global_preferences()
        .is_none());
    assert_ne!(
        run_in_process(&repo_root, ["config", "list", "--global"]).exit_code,
        0
    );

    fs::write(local_preferences_path(&repo_dir), "corrupt local line\n").unwrap();
    assert_ne!(
        run_in_process(&repo_root, ["config", "list", "--local"]).exit_code,
        0
    );

    // Unresolvable global preferences path still surfaces an error.
    for var in ["ORD_CONFIG_HOME", "XDG_CONFIG_HOME", "HOME", "APPDATA"] {
        env.remove(var);
    }
    assert_ne!(
        run_in_process(&repo_root, ["config", "list", "--global"]).exit_code,
        0
    );
}

#[test]
fn directory_free_global_config_verbose_output_and_dir_flag_validation() {
    let dir = TempDir::new("global-config-verbose");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    fs::write(
        global_preferences_path().unwrap(),
        "user.name = Verbose User\n",
    )
    .unwrap();

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();

    for args in [
        vec!["-v", "config", "list", "--global"],
        vec!["-v", "config", "path", "--global"],
        vec!["-v", "config", "get", "--global", "user.name"],
        vec!["--non-interactive", "-v", "config", "list", "--global"],
    ] {
        let out = run_in_process(&repo_root, &args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, 0, "args={args:?}, stderr={stderr}");
        assert!(
            stderr.contains("running command: config"),
            "args={args:?}, stderr={stderr}"
        );
        assert!(
            !stderr.contains("working directory:"),
            "args={args:?}, stderr={stderr}"
        );
    }

    let with_c = run_in_process(
        &repo_root,
        [
            "-C",
            repo_root.to_str().unwrap(),
            "-v",
            "config",
            "path",
            "--global",
        ],
    );
    assert_eq!(with_c.exit_code, 0);
    assert!(String::from_utf8_lossy(&with_c.stderr).contains("working directory:"));

    let missing = dir.0.join("does-not-exist");
    assert_ne!(
        run_in_process(
            &repo_root,
            [
                "-C",
                missing.to_str().unwrap(),
                "config",
                "path",
                "--global",
            ],
        )
        .exit_code,
        0
    );
    assert_ne!(
        run_in_process(
            &repo_root,
            [
                "-R",
                missing.to_str().unwrap(),
                "config",
                "list",
                "--global",
            ],
        )
        .exit_code,
        0
    );
}
