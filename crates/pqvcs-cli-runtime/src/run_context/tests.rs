use std::fs;

use super::{
    AgentCredentials, Presentation, RunContext, AGENT_KEY_VAR, AGENT_RUN_VAR, NON_INTERACTIVE_VAR,
};
use crate::env::EnvGuard;

#[test]
fn is_interactive_gates_on_tty_flag_env_and_agent_run() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let ctx = RunContext::without_directory(Presentation::plain());
    assert!(!ctx.non_interactive());
    assert!(!ctx.is_interactive(false));
    assert!(ctx.is_interactive(true));

    // Explicit --non-interactive disables interactivity even on a TTY.
    let non_interactive_ctx = ctx.clone().with_non_interactive(true);
    assert!(non_interactive_ctx.non_interactive());
    assert!(!non_interactive_ctx.is_interactive(true));
    assert!(!non_interactive_ctx.is_interactive(false));

    // Non-empty ORD_NON_INTERACTIVE disables interactivity on a TTY.
    env.set(NON_INTERACTIVE_VAR, "1");
    assert!(!ctx.is_interactive(true));

    // Empty ORD_NON_INTERACTIVE="" is treated as unset (matching NO_COLOR).
    env.set(NON_INTERACTIVE_VAR, "");
    assert!(ctx.is_interactive(true));
    env.remove(NON_INTERACTIVE_VAR);

    // Explicit agent credentials disable interactivity on a TTY.
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    assert!(agent_ctx.in_agent_run());
    assert!(!agent_ctx.is_interactive(true));

    // ORD_AGENT_RUN / ORD_AGENT_KEY env vars disable interactivity on a TTY.
    env.set(AGENT_RUN_VAR, "00112233");
    assert!(ctx.in_agent_run());
    assert!(!ctx.is_interactive(true));

    // Explicit device-only credentials ignore process-global agent env vars.
    let device_ctx = ctx.clone().without_agent_credentials();
    assert!(!device_ctx.in_agent_run());
    assert!(device_ctx.is_interactive(true));

    env.remove(AGENT_RUN_VAR);
    env.set(AGENT_KEY_VAR, "secret-key");
    assert!(ctx.in_agent_run());
    assert!(!ctx.is_interactive(true));
    env.remove(AGENT_KEY_VAR);

    assert!(ctx.is_interactive(true));
}

#[test]
fn key_store_resolution_precedence_and_platform_default_guardrail() {
    let mut env = EnvGuard::new();
    let root = std::env::temp_dir().join(format!("run-ctx-key-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cfg_home = root.join("cfg");
    let work_dir = home.join("work");
    let repo_dir = work_dir.join("repo-a");
    let other_dir = home.join("other");
    let explicit_keys = root.join("explicit-keys");
    let ord_env_keys = root.join("ord-env-keys");
    let legacy_env_keys = root.join("legacy-env-keys");
    let global_pref_keys = home.join("global-keys");
    let cond_pref_keys = home.join("work-keys");

    for dir in [&repo_dir, &other_dir, &cfg_home] {
        fs::create_dir_all(dir).unwrap();
    }

    env.set("HOME", &home);
    #[cfg(windows)]
    env.set("USERPROFILE", &home);
    env.set(pqvcs_cli_core::prefs::CONFIG_HOME_ENV, &cfg_home);
    env.remove("ORD_KEY_DIR");
    env.remove("PQVCS_KEY_DIR");

    fs::write(
        cfg_home.join("preferences"),
        "key.dir = ~/global-keys\n\n[when.path \"~/work/\"]\nkey.dir = ~/work-keys\n",
    )
    .unwrap();

    // 1. Explicit override wins over everything (env + prefs).
    env.set("ORD_KEY_DIR", &ord_env_keys);
    env.set("PQVCS_KEY_DIR", &legacy_env_keys);
    let ctx_explicit = RunContext::resolve_from(&repo_dir, &[], None)
        .unwrap()
        .with_key_store_dir(&explicit_keys);
    assert_eq!(ctx_explicit.key_store().unwrap().dir(), explicit_keys);

    // 2. ORD_KEY_DIR wins over PQVCS_KEY_DIR and preferences.
    let ctx_work = RunContext::resolve_from(&repo_dir, &[], None).unwrap();
    assert_eq!(ctx_work.key_store().unwrap().dir(), ord_env_keys);

    // 3. PQVCS_KEY_DIR wins over preferences when ORD_KEY_DIR is unset.
    env.remove("ORD_KEY_DIR");
    assert_eq!(ctx_work.key_store().unwrap().dir(), legacy_env_keys);

    // 4. Layered key.dir preference (with ~ expansion) wins when env vars are unset,
    //    and works even with platform-default guardrail enabled.
    env.remove("PQVCS_KEY_DIR");
    RunContext::forbid_platform_default_key_store_for_test();
    assert_eq!(ctx_work.key_store().unwrap().dir(), cond_pref_keys);

    let ctx_other = RunContext::resolve_from(&other_dir, &[], None).unwrap();
    assert_eq!(ctx_other.key_store().unwrap().dir(), global_pref_keys);

    // 5. When neither env vars nor key.dir preference are set, guardrail still fires.
    fs::write(cfg_home.join("preferences"), "user.name = No Key Dir\n").unwrap();
    let ctx_no_key_dir = RunContext::resolve_from(&other_dir, &[], None).unwrap();
    assert!(ctx_no_key_dir.key_store().is_err());

    let _ = fs::remove_dir_all(&root);
}
