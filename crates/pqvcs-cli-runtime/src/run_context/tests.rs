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

#[test]
fn open_repo_read_only_nonblocking_consumes_handoff_and_reports_lock_status() {
    use pqvcs_cli_core::repo::{LockMode, LockProbeStatus, Repo};
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    let root = std::env::temp_dir().join(format!(
        "run-ctx-nonblocking-open-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);
    let repo_root = root.join("repo");
    let outside = root.join("outside");
    fs::create_dir_all(&repo_root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let initialized = Repo::init(&repo_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let expected_root = initialized.root().to_path_buf();
    let expected_dir = initialized.dir().to_path_buf();
    drop(initialized);

    // 1. Consumes VerifiedRepoDiscovery handoff and reports Available when unlocked.
    let ctx = RunContext::resolve_from(&repo_root, &[], None).unwrap();
    assert!(!ctx.has_verified_handoff());
    let discovered_dir = ctx.discover_repo_dir().unwrap();
    assert_eq!(discovered_dir.as_deref(), Some(expected_dir.as_path()));
    assert!(
        ctx.has_verified_handoff(),
        "discover_repo_dir should populate VerifiedRepoDiscovery handoff"
    );

    let (repo, status) = ctx.open_repo_read_only_nonblocking().unwrap();
    assert!(
        !ctx.has_verified_handoff(),
        "open_repo_read_only_nonblocking must consume VerifiedRepoDiscovery handoff"
    );
    assert_eq!(status, LockProbeStatus::Available);
    assert_eq!(repo.root(), expected_root.as_path());
    assert_eq!(repo.dir(), expected_dir.as_path());
    drop(repo);

    // 2. Reports WriterActive when an exclusive writer holds .ord/lock.
    let writer = Repo::open(&repo_root, LockMode::Write).unwrap();
    let ctx_busy = RunContext::resolve_from(&repo_root, &[], None).unwrap();
    let _ = ctx_busy.discover_repo_dir().unwrap();
    assert!(ctx_busy.has_verified_handoff());
    let (repo_busy, status_busy) = ctx_busy.open_repo_read_only_nonblocking().unwrap();
    assert!(!ctx_busy.has_verified_handoff());
    assert_eq!(status_busy, LockProbeStatus::WriterActive);
    assert_eq!(repo_busy.root(), expected_root.as_path());
    drop(repo_busy);
    drop(writer);

    // 3. Reports Missing when .ord/lock is absent, without recreating it.
    let lock_path = expected_dir.join("lock");
    fs::remove_file(&lock_path).unwrap();
    let ctx_missing = RunContext::resolve_from(&repo_root, &[], None).unwrap();
    let _ = ctx_missing.discover_repo_dir().unwrap();
    assert!(ctx_missing.has_verified_handoff());
    let (repo_missing, status_missing) = ctx_missing.open_repo_read_only_nonblocking().unwrap();
    assert!(!ctx_missing.has_verified_handoff());
    assert_eq!(status_missing, LockProbeStatus::Missing);
    assert!(
        !lock_path.exists(),
        "read-only nonblocking open must not recreate .ord/lock"
    );
    assert_eq!(repo_missing.root(), expected_root.as_path());
    drop(repo_missing);

    // 4. Returns NoRepository outside a repository.
    let ctx_outside = RunContext::resolve_from(&outside, &[], None).unwrap();
    assert!(matches!(
        ctx_outside.open_repo_read_only_nonblocking(),
        Err(crate::error::CliError::NoRepository)
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn resolve_from_sets_child_dir_for_default_repository_and_change_dir() {
    let root = std::env::temp_dir().join(format!(
        "run-ctx-child-dir-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);
    let caller = root.join("caller");
    let sub = caller.join("sub");
    let other_repo = root.join("other-repo");
    for dir in [&sub, &other_repo] {
        fs::create_dir_all(dir).unwrap();
    }

    let caller_abs = std::path::absolute(&caller).unwrap();
    let sub_abs = std::path::absolute(&sub).unwrap();
    let other_repo_abs = std::path::absolute(&other_repo).unwrap();

    // Default (no -C, no -R): child_dir tracks caller_cwd so in-process child
    // spawns never inherit the test runner's process CWD.
    let ctx_default = RunContext::resolve_from(&caller, &[], None).unwrap();
    assert_eq!(ctx_default.repo_dir(), caller_abs.as_path());
    assert_eq!(ctx_default.external_dir(), caller_abs.as_path());
    assert_eq!(ctx_default.child_dir(), Some(caller_abs.as_path()));

    // -R <repo>: repo_dir is the target repo while child_dir remains caller_cwd.
    let ctx_repo = RunContext::resolve_from(&caller, &[], Some(&other_repo)).unwrap();
    assert_eq!(ctx_repo.repo_dir(), other_repo_abs.as_path());
    assert_eq!(ctx_repo.external_dir(), caller_abs.as_path());
    assert_eq!(ctx_repo.child_dir(), Some(caller_abs.as_path()));

    // -C <sub_dir>: repo_dir, external_dir, and child_dir all advance to sub_dir.
    let ctx_chdir = RunContext::resolve_from(&caller, std::slice::from_ref(&sub), None).unwrap();
    assert_eq!(ctx_chdir.repo_dir(), sub_abs.as_path());
    assert_eq!(ctx_chdir.external_dir(), sub_abs.as_path());
    assert_eq!(ctx_chdir.child_dir(), Some(sub_abs.as_path()));

    // without_directory has no child_dir.
    let ctx_none = RunContext::without_directory(Presentation::plain());
    assert_eq!(ctx_none.child_dir(), None);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn print_paged_unpaged_writes_complete_output_without_spawning_pager() {
    use super::OutputBuffer;

    let payload = "line 1\nline 2\nline 3\n";

    // 1. Captured OutputBuffer with pager = false writes complete output.
    let stdout_buf = OutputBuffer::new();
    let stderr_buf = OutputBuffer::new();
    let ctx_buf = RunContext::without_directory(Presentation::plain())
        .with_pager_cmd(Some("/nonexistent-ord-pager-binary".to_owned()))
        .with_output_buffers(stdout_buf.clone(), stderr_buf.clone());
    assert!(!ctx_buf.presentation().pager);
    ctx_buf.print_paged("").unwrap();
    ctx_buf.print_paged(payload).unwrap();
    assert_eq!(String::from_utf8(stdout_buf.take_bytes()).unwrap(), payload);
    assert!(stderr_buf.take_bytes().is_empty());

    // 2. Quiet mode suppresses output even when payload is non-empty.
    let ctx_quiet = RunContext::without_directory(Presentation::plain().with_quiet(true))
        .with_output_buffers(stdout_buf.clone(), stderr_buf.clone());
    ctx_quiet.print_paged(payload).unwrap();
    assert!(stdout_buf.take_bytes().is_empty());

    // 3. Captured OutputBuffer with pager = true still captures directly without spawning a pager.
    let ctx_buf_paged = RunContext::without_directory(Presentation {
        pager: true,
        ..Presentation::plain()
    })
    .with_pager_cmd(Some("/nonexistent-ord-pager-binary".to_owned()))
    .with_output_buffers(stdout_buf.clone(), stderr_buf.clone());
    ctx_buf_paged.print_paged(payload).unwrap();
    assert_eq!(String::from_utf8(stdout_buf.take_bytes()).unwrap(), payload);

    // 4. Real stdout sink with pager = false never spawns the configured pager.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "run-ctx-print-paged-unpaged-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let marker = root.join("pager-was-spawned");
        let sentinel = root.join("sentinel-pager.sh");
        fs::write(
            &sentinel,
            format!("#!/bin/sh\necho spawned > \"{}\"\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o755)).unwrap();

        let ctx_direct = RunContext::without_directory(Presentation::plain())
            .with_pager_cmd(Some(sentinel.to_string_lossy().into_owned()));
        assert!(!ctx_direct.has_output_buffers());
        assert!(!ctx_direct.presentation().pager);
        ctx_direct.print_paged(payload).unwrap();
        assert!(
            !marker.exists(),
            "RunContext::print_paged with pager = false must not spawn pager"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
