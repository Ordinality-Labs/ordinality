use std::fs;
use std::path::Path;

use super::*;
use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
use pqvcs_cli_core::keys::{AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli_core::repo::{
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

fn sample_config() -> Config {
    Config {
        format: 1,
        repository: [0x11; 16],
        hash: HashAlgorithm::Sha384,
        profile: Profile::Default,
        case_insensitive: false,
        normalization: pqvcs_cli_core::wc::portable::Normalization::None,
        max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
        git_provenance_trailers: DEFAULT_GIT_PROVENANCE_TRAILERS,
        mergetool: None,
        pre_save_hook: None,
        commit_msg_hook: None,
        post_save_hook: None,
        pre_push_hook: None,
        allow_tracked_pre_save_hook: false,
        allow_tracked_hooks: false,
        git_pre_commit_hook: false,
        git_hooks: false,
        git_pre_push_hook: false,
        hook_timeout_seconds: DEFAULT_HOOK_TIMEOUT_SECONDS,
    }
}

fn write_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn configured_hook_scrubs_agent_env_and_sets_metadata() {
    let dir = TestDir::new("hook-env-scrub");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let report = root.join("env-report.txt");
    let mut env = EnvGuard::new();
    env.set(AGENT_KEY_VAR, "secret-agent-key-material");
    env.set(AGENT_RUN_VAR, "0123456789abcdef0123456789abcdef");
    env.set("GIT_DIR", "/tmp/wrong-git");

    let mut cfg = sample_config();
    #[cfg(not(windows))]
    {
        cfg.pre_save_hook = Some(
            "printf 'key=%s\\nrun=%s\\ngit=%s\\nsigner=%s\\nstage=%s\\nroot=%s\\ncwd=%s\\n' \
             \"${ORD_AGENT_KEY:-absent}\" \"${ORD_AGENT_RUN:-absent}\" \
             \"${GIT_DIR:-absent}\" \"$ORD_SIGNER_KIND\" \"$ORD_HOOK_STAGE\" \"$ORD_REPO_ROOT\" \"$(pwd)\" \
             > env-report.txt"
                .to_owned(),
        );
    }
    #[cfg(windows)]
    {
        cfg.pre_save_hook = Some(
            "(echo key=%ORD_AGENT_KEY%& echo run=%ORD_AGENT_RUN%& echo git=%GIT_DIR%& \
             echo signer=%ORD_SIGNER_KIND%& echo stage=%ORD_HOOK_STAGE%& echo root=%ORD_REPO_ROOT%& echo cwd=%CD%) > env-report.txt"
                .to_owned(),
        );
    }

    run_pre_save(&root, &cfg, false, SignerKind::Agent).unwrap();
    let text = fs::read_to_string(&report).unwrap();
    assert!(!text.contains("secret-agent-key-material"), "{text}");
    assert!(!text.contains("0123456789abcdef0123456789abcdef"), "{text}");
    assert!(!text.contains("/tmp/wrong-git"), "{text}");
    assert!(text.contains("signer=agent"), "{text}");
    assert!(text.contains("stage=pre-save"), "{text}");
    assert!(
        text.contains(&format!("root={}", root.display())),
        "missing repo root in {text}"
    );
}

#[test]
fn native_hook_is_skipped_unless_explicitly_allowed() {
    let dir = TestDir::new("hook-default-opt-out");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    #[cfg(windows)]
    let hook_path = root.join(".ord").join("hooks").join("pre-save.cmd");
    #[cfg(not(windows))]
    let hook_path = root.join(".ord").join("hooks").join("pre-save");
    write_hook(
        &hook_path,
        "#!/bin/sh\necho ran > marker.txt\n",
        "@echo off\r\necho ran> marker.txt\r\n",
    );

    let mut cfg = sample_config();
    assert!(!cfg.allow_tracked_pre_save_hook);
    assert!(!cfg.allow_tracked_hooks);
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(
        !root.join("marker.txt").exists(),
        "native hook must not execute when allow_tracked_pre_save_hook and allow_tracked_hooks are false"
    );

    cfg.allow_tracked_pre_save_hook = true;
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(root.join("marker.txt").is_file());
    fs::remove_file(root.join("marker.txt")).unwrap();

    // allow_tracked_hooks also enables pre-save when allow_tracked_pre_save_hook is false.
    cfg.allow_tracked_pre_save_hook = false;
    cfg.allow_tracked_hooks = true;
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(root.join("marker.txt").is_file());
}

#[test]
fn commit_msg_post_save_and_pre_push_stages_execute_and_respect_opt_in() {
    let dir = TestDir::new("hook-all-stages");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    #[cfg(windows)]
    let ext = ".cmd";
    #[cfg(not(windows))]
    let ext = "";

    let commit_msg_path = root
        .join(".ord")
        .join("hooks")
        .join(format!("commit-msg{ext}"));
    let post_save_path = root
        .join(".ord")
        .join("hooks")
        .join(format!("post-save{ext}"));
    let pre_push_path = root
        .join(".ord")
        .join("hooks")
        .join(format!("pre-push{ext}"));

    write_hook(
        &commit_msg_path,
        "#!/bin/sh\nprintf '[NATIVE] %s\\n' \"$(cat \"$1\")\" > \"$1\"\n",
        "@echo off\r\nset /p msg=<\"%ORD_COMMIT_MSG_FILE%\"\r\necho [NATIVE] %msg%> \"%ORD_COMMIT_MSG_FILE%\"\r\n",
    );
    write_hook(
        &post_save_path,
        "#!/bin/sh\necho \"$ORD_HOOK_STAGE\" > post-save.txt\n",
        "@echo off\r\necho %ORD_HOOK_STAGE%> post-save.txt\r\n",
    );
    write_hook(
        &pre_push_path,
        "#!/bin/sh\necho \"$ORD_HOOK_STAGE\" > pre-push.txt\n",
        "@echo off\r\necho %ORD_HOOK_STAGE%> pre-push.txt\r\n",
    );

    let mut cfg = sample_config();
    // All tracked hooks skipped by default.
    let unchanged = run_commit_msg(&root, &cfg, false, SignerKind::Device, "hello").unwrap();
    assert_eq!(unchanged, "hello");
    run_post_save(&root, &cfg, SignerKind::Device).unwrap();
    run_pre_push(&root, &cfg, SignerKind::Device).unwrap();
    assert!(!root.join("post-save.txt").exists());
    assert!(!root.join("pre-push.txt").exists());

    // Opting in via allow_tracked_hooks enables commit-msg, post-save, and pre-push.
    cfg.allow_tracked_hooks = true;
    #[cfg(not(windows))]
    {
        cfg.commit_msg_hook = Some("printf '%s [CFG]\\n' \"$(cat \"$1\")\" > \"$1\"".to_owned());
        cfg.post_save_hook = Some("echo cfg-post >> post-save.txt".to_owned());
        cfg.pre_push_hook = Some("echo cfg-push >> pre-push.txt".to_owned());
    }
    #[cfg(windows)]
    {
        cfg.post_save_hook = Some("echo cfg-post>> post-save.txt".to_owned());
        cfg.pre_push_hook = Some("echo cfg-push>> pre-push.txt".to_owned());
    }

    let updated = run_commit_msg(&root, &cfg, false, SignerKind::Device, "hello").unwrap();
    #[cfg(not(windows))]
    assert_eq!(updated, "[NATIVE] hello [CFG]");
    #[cfg(windows)]
    assert!(updated.contains("[NATIVE]"), "{updated}");

    run_post_save(&root, &cfg, SignerKind::Device).unwrap();
    let post_text = fs::read_to_string(root.join("post-save.txt")).unwrap();
    assert!(post_text.contains("post-save"), "{post_text}");
    assert!(post_text.contains("cfg-post"), "{post_text}");

    run_pre_push(&root, &cfg, SignerKind::Device).unwrap();
    let push_text = fs::read_to_string(root.join("pre-push.txt")).unwrap();
    assert!(push_text.contains("pre-push"), "{push_text}");
    assert!(push_text.contains("cfg-push"), "{push_text}");
}

#[test]
fn timed_out_hook_is_terminated_and_reports_stage_and_timeout() {
    let dir = TestDir::new("hook-timeout");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    let mut cfg = sample_config();
    cfg.hook_timeout_seconds = 1;
    #[cfg(not(windows))]
    {
        cfg.pre_push_hook = Some("sleep 30".to_owned());
    }
    #[cfg(windows)]
    {
        cfg.pre_push_hook = Some("ping -n 30 127.0.0.1 >nul".to_owned());
    }

    let start = std::time::Instant::now();
    let err = run_pre_push(&root, &cfg, SignerKind::Device).unwrap_err();
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "timed-out hook took too long to terminate: {elapsed:?}"
    );
    match &err {
        CliError::HookFailed {
            stage,
            hook,
            reason,
        } => {
            assert_eq!(stage, "pre-push");
            assert_eq!(hook, "config pre_push_hook");
            assert!(reason.contains("timed out after 1s"), "{reason}");
        }
        other => panic!("expected HookFailed, got {other:?}"),
    }
    let rendered = err.to_string();
    assert!(rendered.contains("pre-push hook"), "{rendered}");
    assert!(rendered.contains("timed out after 1s"), "{rendered}");
}

#[test]
fn timeout_zero_disables_timeout_enforcement() {
    let dir = TestDir::new("hook-timeout-disabled");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    let mut cfg = sample_config();
    cfg.hook_timeout_seconds = 0;
    assert_eq!(cfg.hook_timeout(), None);
    #[cfg(not(windows))]
    {
        cfg.post_save_hook = Some("echo ok > done.txt".to_owned());
    }
    #[cfg(windows)]
    {
        cfg.post_save_hook = Some("echo ok> done.txt".to_owned());
    }

    run_post_save(&root, &cfg, SignerKind::Device).unwrap();
    assert!(root.join("done.txt").is_file());
}

#[test]
fn non_regular_hook_files_are_refused() {
    let dir = TestDir::new("hook-non-regular");
    let root = dir.path().join("repo");
    let hook_path = root.join(".ord").join("hooks").join("pre-save");
    fs::create_dir_all(&hook_path).unwrap();

    let mut cfg = sample_config();
    cfg.allow_tracked_pre_save_hook = true;

    let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
    assert!(
        matches!(err, CliError::HookFailed { ref stage, .. } if stage == "pre-save"),
        "expected HookFailed for directory, got {err:?}"
    );
    fs::remove_dir(&hook_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Broken symlink is refused.
        symlink(root.join("does-not-exist"), &hook_path).unwrap();
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for broken symlink, got {err:?}"
        );
        fs::remove_file(&hook_path).unwrap();

        // Valid symlink pointing to an executable regular file is also refused.
        let target_script = dir.path().join("real-hook.sh");
        write_hook(
            &target_script,
            "#!/bin/sh\necho symlink-ran > symlink-marker.txt\n",
            "",
        );
        symlink(&target_script, &hook_path).unwrap();
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for valid symlink, got {err:?}"
        );
        assert!(!root.join("symlink-marker.txt").exists());
        fs::remove_file(&hook_path).unwrap();

        // FIFO is refused without blocking.
        crate::mkfifo_for_test(&hook_path, "0700");
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for FIFO, got {err:?}"
        );
        fs::remove_file(&hook_path).unwrap();

        // Symlinked parent directory (.ord/hooks -> external dir) is refused.
        let external_hooks = dir.path().join("external-hooks");
        write_hook(
            &external_hooks.join("pre-save"),
            "#!/bin/sh\necho parent-symlink-ran > parent-marker.txt\n",
            "",
        );
        let hooks_dir = root.join(".ord").join("hooks");
        fs::remove_dir(&hooks_dir).unwrap();
        symlink(&external_hooks, &hooks_dir).unwrap();
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for symlinked parent directory, got {err:?}"
        );
        assert!(!root.join("parent-marker.txt").exists());
    }
}

#[test]
fn git_pre_commit_resolution_respects_core_hooks_path_and_default_fallback() {
    let dir = TestDir::new("hook-git-path");
    let home = TestDir::new("hook-git-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    assert!(real_git(&root, &["init", "--quiet", "--template="])
        .status
        .success());

    // Default fallback: .git/hooks/pre-commit.
    #[cfg(windows)]
    let default_hook = root.join(".git/hooks/pre-commit.cmd");
    #[cfg(not(windows))]
    let default_hook = root.join(".git/hooks/pre-commit");
    write_hook(
        &default_hook,
        "#!/bin/sh\necho default > ran.txt\n",
        "@echo off\r\necho default> ran.txt\r\n",
    );
    assert_eq!(
        resolve_git_pre_commit_hook(&root).unwrap(),
        Some(default_hook.clone())
    );

    // Relative core.hooksPath overrides default.
    assert!(real_git(&root, &["config", "core.hooksPath", ".githooks"])
        .status
        .success());
    #[cfg(windows)]
    let custom_rel = root.join(".githooks/pre-commit.cmd");
    #[cfg(not(windows))]
    let custom_rel = root.join(".githooks/pre-commit");
    write_hook(
        &custom_rel,
        "#!/bin/sh\necho custom-rel > ran.txt\n",
        "@echo off\r\necho custom-rel> ran.txt\r\n",
    );
    assert_eq!(
        resolve_git_pre_commit_hook(&root).unwrap(),
        Some(custom_rel.clone())
    );

    // Absolute core.hooksPath overrides relative.
    let abs_dir = dir.path().join("abs-hooks");
    #[cfg(windows)]
    let custom_abs = abs_dir.join("pre-commit.cmd");
    #[cfg(not(windows))]
    let custom_abs = abs_dir.join("pre-commit");
    write_hook(
        &custom_abs,
        "#!/bin/sh\necho custom-abs > ran.txt\n",
        "@echo off\r\necho custom-abs> ran.txt\r\n",
    );
    assert!(real_git(
        &root,
        &["config", "core.hooksPath", abs_dir.to_str().unwrap()]
    )
    .status
    .success());
    assert_eq!(
        resolve_git_pre_commit_hook(&root).unwrap(),
        Some(custom_abs)
    );
}
