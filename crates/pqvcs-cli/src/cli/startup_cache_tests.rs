use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::prefs::{global_preferences_path, local_preferences_path, PrefKey};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use super::{
    cli_flags_decide_ui_prefs, dispatch, expand_cli_aliases_with_state, load_ui_preferences,
    match_fast_path, reset_startup_ui_prefs_loads, run_in_process, startup_prefs_mode,
    startup_ui_prefs_loads, StartupPrefsMode, StartupState,
};
use crate::commands::config::{self, ConfigCommand, ConfigGetArgs, ConfigSetArgs};
use crate::commands::OutputBuffer;
use crate::term::{ColorChoice, TimeChoice, TimePref, Verbosity};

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
            when_path: None,
            when_remote: None,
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
            when_path: None,
            when_remote: None,
        }),
        &ctx,
    )
    .unwrap();
    let out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert_eq!(out.trim(), "8");
}

#[test]
fn alias_expansion_reuses_startup_state_without_reloading_disk_prefs() {
    let dir = TempDir::new("alias-reuse");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    fs::write(
        local_preferences_path(&repo_dir),
        "alias.st = status\nui.color = always\ndiff.context = 6\n",
    )
    .unwrap();

    let mut state = StartupState::new(Some(&repo_root));
    let raw = vec![OsString::from("ord"), OsString::from("st")];
    let expanded = expand_cli_aliases_with_state(&mut state, raw).unwrap();
    assert_eq!(
        expanded,
        vec![OsString::from("ord"), OsString::from("status")]
    );

    // Mutate disk preferences after alias expansion; load_ui_preferences must
    // reuse the cached StartupState without re-reading disk when (-C, -R) match.
    fs::write(
        local_preferences_path(&repo_dir),
        "alias.st = status\nui.color = never\ndiff.context = 1\n",
    )
    .unwrap();

    let startup = state.load_ui_preferences(&[], None, StartupPrefsMode::Repository);
    assert_eq!(startup.ui_prefs.color, Some(ColorChoice::Always));
    let ctx = startup
        .resolved_ctx
        .expect("resolved_ctx should be reused from alias expansion");
    assert_eq!(
        ctx.discover_repo_dir().unwrap().as_deref(),
        Some(repo_dir.as_path())
    );
    let prefs = ctx.layered_preferences(Some(&repo_dir)).unwrap();
    assert_eq!(
        prefs.configured_get(&PrefKey::DiffContext).map(|(v, _)| v),
        Some("6")
    );
}

#[test]
fn alias_expansion_with_change_dir_or_repository_invalidates_startup_cache() {
    let dir = TempDir::new("alias-invalidate");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_a = dir.0.join("repo-a");
    let repo_b = dir.0.join("repo-b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    let a = Repo::init(&repo_a, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let a_dir = a.dir().to_path_buf();
    drop(a);
    let b = Repo::init(&repo_b, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let b_dir = b.dir().to_path_buf();
    drop(b);

    fs::write(
        local_preferences_path(&a_dir),
        format!(
            "alias.go_c = -C {} config get diff.context\nalias.go_r = -R {} config get diff.context\nui.color = never\ndiff.context = 2\n",
            repo_b.display(),
            repo_b.display()
        ),
    )
    .unwrap();
    fs::write(
        local_preferences_path(&b_dir),
        "ui.color = always\ndiff.context = 9\n",
    )
    .unwrap();

    // Unit-level verification: -C introduced by alias invalidates cache and loads repo-b.
    let mut state_c = StartupState::new(Some(&repo_a));
    let expanded_c = expand_cli_aliases_with_state(
        &mut state_c,
        vec![OsString::from("ord"), OsString::from("go_c")],
    )
    .unwrap();
    assert_eq!(
        expanded_c,
        vec![
            OsString::from("ord"),
            OsString::from("-C"),
            repo_b.as_os_str().to_os_string(),
            OsString::from("config"),
            OsString::from("get"),
            OsString::from("diff.context"),
        ]
    );
    let startup_c = state_c.load_ui_preferences(
        &[PathBuf::from(&repo_b)],
        None,
        StartupPrefsMode::Repository,
    );
    assert_eq!(startup_c.ui_prefs.color, Some(ColorChoice::Always));
    let ctx_c = startup_c.resolved_ctx.unwrap();
    assert_eq!(
        ctx_c.discover_repo_dir().unwrap().as_deref(),
        Some(b_dir.as_path())
    );
    assert_eq!(
        ctx_c
            .layered_preferences(Some(&b_dir))
            .unwrap()
            .configured_get(&PrefKey::DiffContext)
            .map(|(v, _)| v),
        Some("9")
    );

    // Unit-level verification: -R introduced by alias invalidates cache and loads repo-b.
    let mut state_r = StartupState::new(Some(&repo_a));
    let _ = expand_cli_aliases_with_state(
        &mut state_r,
        vec![OsString::from("ord"), OsString::from("go_r")],
    )
    .unwrap();
    let startup_r =
        state_r.load_ui_preferences(&[], Some(repo_b.as_path()), StartupPrefsMode::Repository);
    assert_eq!(startup_r.ui_prefs.color, Some(ColorChoice::Always));
    let ctx_r = startup_r.resolved_ctx.unwrap();
    assert_eq!(
        ctx_r.discover_repo_dir().unwrap().as_deref(),
        Some(b_dir.as_path())
    );

    // End-to-end in-process verification for both -C and -R aliases.
    let out_c = run_in_process(&repo_a, ["go_c"]);
    assert_eq!(
        out_c.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&out_c.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out_c.stdout).trim(), "9");

    let out_r = run_in_process(&repo_a, ["go_r"]);
    assert_eq!(
        out_r.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&out_r.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out_r.stdout).trim(), "9");

    // Combining -C on command line with -R inside alias still reports conflict.
    let out_conflict = run_in_process(&repo_a, ["-C", repo_a.to_str().unwrap(), "go_r"]);
    assert_eq!(out_conflict.exit_code, 2);
}

#[test]
fn global_only_startup_mode_skips_repo_discovery_and_reads_global_prefs() {
    let dir = TempDir::new("global-only");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let global_path = global_preferences_path().unwrap();
    fs::create_dir_all(global_path.parent().unwrap()).unwrap();
    fs::write(&global_path, "ui.color = always\n").unwrap();

    // Parent repo has corrupt local preferences and overrides ui.color = never.
    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(local_preferences_path(repo.dir()), "not valid prefs\n").unwrap();
    drop(repo);

    let mut state = StartupState::new(Some(&repo_root));
    let startup = state.load_ui_preferences(&[], None, StartupPrefsMode::GlobalOnly);
    assert_eq!(
        startup.ui_prefs.color,
        Some(ColorChoice::Always),
        "GlobalOnly mode should load global user preferences and ignore repo-local preferences"
    );
    assert!(startup.resolved_ctx.is_some());
}

#[test]
fn gated_commands_skip_eager_prefs_while_config_list_and_styled_commands_keep_them() {
    let parse_mode = |args: &[&str]| {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let cli = dispatch::parse_cli_from(&os_args).unwrap();
        startup_prefs_mode(&cli.command)
    };
    assert_eq!(
        parse_mode(&["ord", "config", "get", "format"]),
        StartupPrefsMode::None
    );
    assert_eq!(
        parse_mode(&["ord", "config", "set", "max_new_file_size", "1048576"]),
        StartupPrefsMode::None
    );
    assert_eq!(
        parse_mode(&["ord", "config", "unset", "max_new_file_size"]),
        StartupPrefsMode::None
    );
    assert_eq!(
        parse_mode(&["ord", "config", "path"]),
        StartupPrefsMode::None
    );
    assert_eq!(
        parse_mode(&["ord", "config", "list"]),
        StartupPrefsMode::Repository
    );
    assert_eq!(parse_mode(&["ord", "status"]), StartupPrefsMode::Repository);
    assert_eq!(parse_mode(&["ord", "log"]), StartupPrefsMode::Repository);

    let fast_mode = |args: &[&str]| {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        match_fast_path(&os_args)
            .expect("should match fast path")
            .startup_prefs_mode()
    };
    assert_eq!(
        fast_mode(&["config", "get", "format"]),
        StartupPrefsMode::None
    );
    assert_eq!(fast_mode(&["config", "path"]), StartupPrefsMode::None);
    assert_eq!(fast_mode(&["config", "list"]), StartupPrefsMode::Repository);
    assert_eq!(fast_mode(&["status"]), StartupPrefsMode::Repository);

    let dir = TempDir::new("gated-prefs");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    // Corrupt local preferences must not break gated storage-config commands,
    // while `config list` must still report the corrupt preference file.
    fs::write(local_preferences_path(&repo_dir), "corrupt pref line\n").unwrap();

    let get_out = run_in_process(&repo_root, ["config", "get", "format"]);
    assert_eq!(
        get_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&get_out.stdout).trim(), "1");

    let path_out = run_in_process(&repo_root, ["config", "path"]);
    assert_eq!(path_out.exit_code, 0);

    let set_out = run_in_process(
        &repo_root,
        ["config", "set", "max_new_file_size", "2097152"],
    );
    assert_eq!(
        set_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let unset_out = run_in_process(&repo_root, ["config", "unset", "max_new_file_size"]);
    assert_eq!(
        unset_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&unset_out.stderr)
    );

    let list_out = run_in_process(&repo_root, ["config", "list"]);
    assert_ne!(
        list_out.exit_code, 0,
        "ord config list must still report corrupt preference files"
    );
}

#[test]
fn styled_commands_still_honor_ui_preferences_and_aliases_reuse_cached_context() {
    let dir = TempDir::new("ui-prefs-and-alias");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    fs::write(
        local_preferences_path(&repo_dir),
        "ui.color = always\nui.pager = never\nui.time = utc\nalias.fmt = config get format\n",
    )
    .unwrap();

    let startup = load_ui_preferences(Some(&repo_root), &[], None);
    assert_eq!(startup.ui_prefs.color, Some(ColorChoice::Always));
    assert_eq!(startup.ui_prefs.pager.as_deref(), Some("never"));
    assert_eq!(startup.ui_prefs.time, Some(TimePref::Utc));

    let list_out = run_in_process(&repo_root, ["config", "list"]);
    assert_eq!(
        list_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&list_out.stdout).contains("\x1b["),
        "ord config list must honor ui.color = always"
    );

    // Alias expanding to a gated command still reuses cached StartupState context.
    let mut state = StartupState::new(Some(&repo_root));
    let expanded = expand_cli_aliases_with_state(
        &mut state,
        vec![OsString::from("ord"), OsString::from("fmt")],
    )
    .unwrap();
    assert_eq!(
        expanded,
        vec![
            OsString::from("ord"),
            OsString::from("config"),
            OsString::from("get"),
            OsString::from("format"),
        ]
    );
    let cached_ctx = state
        .take_matching_context(&[], None)
        .expect("alias-cached context should be available for gated command");
    assert_eq!(
        cached_ctx.discover_repo_dir().unwrap().as_deref(),
        Some(repo_dir.as_path())
    );

    let alias_out = run_in_process(&repo_root, ["fmt"]);
    assert_eq!(
        alias_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&alias_out.stdout).trim(), "1");
}

#[test]
fn config_list_global_uses_global_only_mode_honors_global_ui_prefs_and_ignores_corrupt_local() {
    let parse_mode = |args: &[&str]| {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        startup_prefs_mode(&dispatch::parse_cli_from(&os_args).unwrap().command)
    };
    assert_eq!(
        parse_mode(&["ord", "config", "list", "--global"]),
        StartupPrefsMode::GlobalOnly
    );
    assert_eq!(
        parse_mode(&["ord", "config", "list"]),
        StartupPrefsMode::Repository
    );
    assert_eq!(
        parse_mode(&["ord", "config", "list", "--local"]),
        StartupPrefsMode::Repository
    );

    let fast_mode = |args: &[&str]| {
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        match_fast_path(&os_args).unwrap().startup_prefs_mode()
    };
    assert_eq!(
        fast_mode(&["config", "list", "--global"]),
        StartupPrefsMode::GlobalOnly
    );
    assert_eq!(fast_mode(&["config", "list"]), StartupPrefsMode::Repository);
    assert_eq!(
        fast_mode(&["config", "list", "--local"]),
        StartupPrefsMode::Repository
    );

    let dir = TempDir::new("config-list-global");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let global_path = global_preferences_path().unwrap();
    fs::write(
        &global_path,
        "ui.color = always\nui.pager = never\nuser.name = Global User\n",
    )
    .unwrap();

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let repo = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    fs::write(local_preferences_path(repo.dir()), "not valid prefs\n").unwrap();
    drop(repo);

    let mut state = StartupState::new(None);
    let startup = state.load_global_ui_preferences_without_directory();
    assert_eq!(startup.ui_prefs.color, Some(ColorChoice::Always));
    assert_eq!(startup.ui_prefs.pager.as_deref(), Some("never"));
    let ctx = startup
        .resolved_ctx
        .expect("GlobalOnly should return a RunContext");
    assert!(ctx.repo_dir().as_os_str().is_empty());
    assert_eq!(
        ctx.cached_global_preferences()
            .and_then(|p| p.get(&PrefKey::UserName).map(str::to_owned)),
        Some("Global User".to_owned())
    );

    let list_out = run_in_process(&repo_root, ["config", "list", "--global"]);
    assert_eq!(
        list_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        stdout.contains("\x1b["),
        "must honor global ui.color = always"
    );
    assert!(stdout.contains("Global User"));
}

#[test]
fn explicit_ui_flags_skip_eager_startup_preference_reads() {
    assert!(cli_flags_decide_ui_prefs(
        Some(ColorChoice::Never),
        true,
        Some(TimeChoice::Utc),
        Verbosity::Normal,
    ));
    assert!(cli_flags_decide_ui_prefs(
        Some(ColorChoice::Always),
        false,
        Some(TimeChoice::Relative),
        Verbosity::Quiet,
    ));
    assert!(!cli_flags_decide_ui_prefs(
        Some(ColorChoice::Auto),
        true,
        Some(TimeChoice::Utc),
        Verbosity::Normal,
    ));
    assert!(!cli_flags_decide_ui_prefs(
        None,
        true,
        Some(TimeChoice::Utc),
        Verbosity::Normal,
    ));
    assert!(!cli_flags_decide_ui_prefs(
        Some(ColorChoice::Never),
        false,
        Some(TimeChoice::Utc),
        Verbosity::Normal,
    ));
    assert!(!cli_flags_decide_ui_prefs(
        Some(ColorChoice::Never),
        true,
        None,
        Verbosity::Normal,
    ));

    let parsed = dispatch::parse_cli_from(&[
        OsString::from("ord"),
        OsString::from("--color"),
        OsString::from("never"),
        OsString::from("--no-pager"),
        OsString::from("--time"),
        OsString::from("utc"),
        OsString::from("status"),
    ])
    .unwrap();
    let verbosity = Verbosity::from_flags(parsed.global.quiet, parsed.global.verbose);
    assert!(cli_flags_decide_ui_prefs(
        parsed.global.color,
        parsed.global.no_pager,
        parsed.global.time,
        verbosity,
    ));

    let dir = TempDir::new("explicit-ui-flags");
    let cfg_home = dir.0.join("cfg");
    fs::create_dir_all(&cfg_home).unwrap();
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);

    let repo_root = dir.0.join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let init_out = run_in_process(&repo_root, ["init"]);
    assert_eq!(
        init_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let repo_dir = repo_root.join(".ord");

    fs::write(
        local_preferences_path(&repo_dir),
        "ui.color = always\ndiff.context = 6\n",
    )
    .unwrap();

    // Non-preference command with explicit UI flags skips eager preference reads
    // and respects `--color never`.
    reset_startup_ui_prefs_loads();
    let status_out = run_in_process(
        &repo_root,
        ["--color", "never", "--no-pager", "--time", "utc", "status"],
    );
    assert_eq!(
        status_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    assert_eq!(
        startup_ui_prefs_loads(),
        0,
        "--color never --no-pager --time utc must skip eager startup preference loading"
    );
    assert!(
        !String::from_utf8_lossy(&status_out.stdout).contains("\x1b["),
        "explicit --color never must override ui.color = always"
    );

    // With `--color auto`, startup still loads UI preferences.
    reset_startup_ui_prefs_loads();
    let auto_out = run_in_process(
        &repo_root,
        ["--color", "auto", "--no-pager", "--time", "utc", "status"],
    );
    assert_eq!(auto_out.exit_code, 0);
    assert_eq!(startup_ui_prefs_loads(), 1);

    // Commands that need non-UI preferences still load them on demand.
    reset_startup_ui_prefs_loads();
    let list_out = run_in_process(
        &repo_root,
        [
            "--color",
            "never",
            "--no-pager",
            "--time",
            "utc",
            "config",
            "list",
        ],
    );
    assert_eq!(
        list_out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    assert_eq!(
        startup_ui_prefs_loads(),
        0,
        "startup should skip eager preference loading before on-demand config list load"
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        !list_stdout.contains("\x1b["),
        "explicit --color never must remain in effect for on-demand preference commands"
    );
    assert!(list_stdout.contains("diff.context = 6"));
}
