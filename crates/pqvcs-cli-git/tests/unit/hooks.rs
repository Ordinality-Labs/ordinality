use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::repo::Config;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::keys::AGENT_KEY_VAR;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
use pqvcs_cli_git::hooks::*;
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
        max_new_file_size: pqvcs_cli_core::repo::DEFAULT_MAX_NEW_FILE_SIZE,
        git_provenance_trailers: pqvcs_cli_core::repo::DEFAULT_GIT_PROVENANCE_TRAILERS,
        mergetool: None,
        pre_save_hook: None,
        allow_tracked_pre_save_hook: false,
        git_pre_commit_hook: false,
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
            "printf 'key=%s\\nrun=%s\\ngit=%s\\nsigner=%s\\nroot=%s\\ncwd=%s\\n' \
             \"${ORD_AGENT_KEY:-absent}\" \"${ORD_AGENT_RUN:-absent}\" \
             \"${GIT_DIR:-absent}\" \"$ORD_SIGNER_KIND\" \"$ORD_REPO_ROOT\" \"$(pwd)\" \
             > env-report.txt"
                .to_owned(),
        );
    }
    #[cfg(windows)]
    {
        cfg.pre_save_hook = Some(
            "(echo key=%ORD_AGENT_KEY%& echo run=%ORD_AGENT_RUN%& echo git=%GIT_DIR%& \
             echo signer=%ORD_SIGNER_KIND%& echo root=%ORD_REPO_ROOT%& echo cwd=%CD%) > env-report.txt"
                .to_owned(),
        );
    }

    run_pre_save(&root, &cfg, false, SignerKind::Agent).unwrap();
    let text = fs::read_to_string(&report).unwrap();
    assert!(!text.contains("secret-agent-key-material"), "{text}");
    assert!(!text.contains("0123456789abcdef0123456789abcdef"), "{text}");
    assert!(!text.contains("/tmp/wrong-git"), "{text}");
    assert!(text.contains("signer=agent"), "{text}");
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
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(
        !root.join("marker.txt").exists(),
        "native hook must not execute when allow_tracked_pre_save_hook is false"
    );

    cfg.allow_tracked_pre_save_hook = true;
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert!(root.join("marker.txt").is_file());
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
        matches!(err, CliError::HookFailed { .. }),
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
        pqvcs_cli_git::mkfifo_for_test(&hook_path, "0700");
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
