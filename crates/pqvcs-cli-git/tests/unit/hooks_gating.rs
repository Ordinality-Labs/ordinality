use std::fs;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::{
    Config, DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
};
use pqvcs_cli_git::git::binary::test_support::TestDir;
use pqvcs_cli_git::hooks::{
    detect_tracked_hooks, has_commit_msg_hooks, has_post_save_hooks, has_pre_save_hooks,
    has_save_hooks, run_pre_save, SignerKind,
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
        lock_timeout_ms: None,
        auto_pack_loose_objects: DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
        auto_pack_loose_bytes: DEFAULT_AUTO_PACK_LOOSE_BYTES,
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
fn hook_predicates_gate_tracked_hooks_on_config_and_reject_invalid_when_enabled() {
    let dir = TestDir::new("hook-predicate-gating");
    let root = dir.path().join("repo");
    let hooks_dir = root.join(".ord").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();

    #[cfg(windows)]
    let ext = ".cmd";
    #[cfg(not(windows))]
    let ext = "";
    let pre_save = hooks_dir.join(format!("pre-save{ext}"));
    let commit_msg = hooks_dir.join(format!("commit-msg{ext}"));
    let post_save = hooks_dir.join(format!("post-save{ext}"));

    let mut cfg = sample_config();

    // 1. Disabled executable hooks return Ok(false) across all predicates.
    for path in [&pre_save, &commit_msg, &post_save] {
        write_hook(path, "#!/bin/sh\nexit 0\n", "@echo off\r\nexit /b 0\r\n");
    }
    assert!(!has_pre_save_hooks(&root, &cfg, false).unwrap());
    assert!(!has_commit_msg_hooks(&root, &cfg, false).unwrap());
    assert!(!has_save_hooks(&root, &cfg, false).unwrap());
    assert!(!has_post_save_hooks(&root, &cfg).unwrap());

    // Enabled executable hooks return Ok(true) for the enabled stages.
    cfg.allow_tracked_pre_save_hook = true;
    assert!(has_pre_save_hooks(&root, &cfg, false).unwrap());
    assert!(has_save_hooks(&root, &cfg, false).unwrap());
    assert!(!has_commit_msg_hooks(&root, &cfg, false).unwrap());
    assert!(!has_post_save_hooks(&root, &cfg).unwrap());
    cfg.allow_tracked_hooks = true;
    assert!(has_commit_msg_hooks(&root, &cfg, false).unwrap());
    assert!(has_post_save_hooks(&root, &cfg).unwrap());

    // 2. Non-regular entries (directories) are ignored when disabled and rejected when enabled.
    cfg.allow_tracked_pre_save_hook = false;
    cfg.allow_tracked_hooks = false;
    for path in [&pre_save, &commit_msg, &post_save] {
        fs::remove_file(path).unwrap();
        fs::create_dir(path).unwrap();
    }
    assert!(!has_pre_save_hooks(&root, &cfg, false).unwrap());
    assert!(!has_commit_msg_hooks(&root, &cfg, false).unwrap());
    assert!(!has_save_hooks(&root, &cfg, false).unwrap());
    assert!(!has_post_save_hooks(&root, &cfg).unwrap());

    // Configured hooks still report Ok(true) even when disabled tracked entries are directories.
    cfg.pre_save_hook = Some("true".to_owned());
    cfg.commit_msg_hook = Some("true".to_owned());
    cfg.post_save_hook = Some("true".to_owned());
    assert!(has_pre_save_hooks(&root, &cfg, false).unwrap());
    assert!(has_commit_msg_hooks(&root, &cfg, false).unwrap());
    assert!(has_save_hooks(&root, &cfg, false).unwrap());
    assert!(has_post_save_hooks(&root, &cfg).unwrap());
    cfg.pre_save_hook = None;
    cfg.commit_msg_hook = None;
    cfg.post_save_hook = None;

    cfg.allow_tracked_pre_save_hook = true;
    assert!(matches!(
        has_pre_save_hooks(&root, &cfg, false),
        Err(CliError::HookFailed { .. })
    ));
    assert!(matches!(
        has_save_hooks(&root, &cfg, false),
        Err(CliError::HookFailed { .. })
    ));
    cfg.allow_tracked_pre_save_hook = false;
    cfg.allow_tracked_hooks = true;
    assert!(matches!(
        has_commit_msg_hooks(&root, &cfg, false),
        Err(CliError::HookFailed { .. })
    ));
    assert!(matches!(
        has_post_save_hooks(&root, &cfg),
        Err(CliError::HookFailed { .. })
    ));
    for path in [&pre_save, &commit_msg, &post_save] {
        fs::remove_dir(path).unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        cfg.allow_tracked_hooks = false;
        let target = dir.path().join("real-hook.sh");
        write_hook(&target, "#!/bin/sh\nexit 0\n", "");

        // Non-executable regular file returns Ok(false) whether disabled or enabled.
        fs::write(&pre_save, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&pre_save, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!has_pre_save_hooks(&root, &cfg, false).unwrap());
        cfg.allow_tracked_pre_save_hook = true;
        assert!(!has_pre_save_hooks(&root, &cfg, false).unwrap());
        cfg.allow_tracked_pre_save_hook = false;
        fs::remove_file(&pre_save).unwrap();

        // Valid symlink, broken symlink, and FIFO are ignored when disabled, rejected when enabled.
        for kind in ["valid-symlink", "broken-symlink", "fifo"] {
            match kind {
                "valid-symlink" => symlink(&target, &pre_save).unwrap(),
                "broken-symlink" => symlink(root.join("missing"), &pre_save).unwrap(),
                "fifo" => pqvcs_cli_git::mkfifo_for_test(&pre_save, "0700"),
                _ => unreachable!(),
            }
            assert!(
                !has_pre_save_hooks(&root, &cfg, false).unwrap(),
                "{kind} should be ignored when disabled"
            );
            assert!(
                !has_save_hooks(&root, &cfg, false).unwrap(),
                "{kind} should be ignored by has_save_hooks when disabled"
            );
            cfg.allow_tracked_pre_save_hook = true;
            assert!(
                matches!(
                    has_pre_save_hooks(&root, &cfg, false),
                    Err(CliError::HookFailed { .. })
                ),
                "{kind} should fail when enabled"
            );
            cfg.allow_tracked_pre_save_hook = false;
            fs::remove_file(&pre_save).unwrap();
        }
    }
}

#[test]
fn tracked_ordhooks_take_precedence_over_legacy_and_detect_safely() {
    let dir = TestDir::new("hook-ordhooks");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    #[cfg(windows)]
    let ext = ".cmd";
    #[cfg(not(windows))]
    let ext = "";

    let tracked_pre_save = root.join(".ordhooks").join(format!("pre-save{ext}"));
    let legacy_pre_save = root
        .join(".ord")
        .join("hooks")
        .join(format!("pre-save{ext}"));

    // 1. Legacy .ord/hooks/pre-save runs when .ordhooks/pre-save is absent.
    write_hook(
        &legacy_pre_save,
        "#!/bin/sh\necho legacy > which.txt\n",
        "@echo off\r\necho legacy> which.txt\r\n",
    );
    assert!(detect_tracked_hooks(&root).is_empty());

    let mut cfg = sample_config();
    cfg.allow_tracked_pre_save_hook = true;
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("which.txt")).unwrap().trim(),
        "legacy"
    );

    // 2. When .ordhooks/pre-save exists, it takes precedence over .ord/hooks/pre-save
    //    and is detected by detect_tracked_hooks.
    write_hook(
        &tracked_pre_save,
        "#!/bin/sh\necho tracked > which.txt\n",
        "@echo off\r\necho tracked> which.txt\r\n",
    );
    assert_eq!(detect_tracked_hooks(&root), vec!["pre-save"]);
    run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("which.txt")).unwrap().trim(),
        "tracked"
    );

    // 3. Symlinked .ordhooks directory is refused on execution and ignored on detection.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let external = dir.path().join("external-ordhooks");
        write_hook(
            &external.join("pre-save"),
            "#!/bin/sh\necho evil > evil.txt\n",
            "",
        );
        fs::remove_dir_all(root.join(".ordhooks")).unwrap();
        symlink(&external, root.join(".ordhooks")).unwrap();
        assert!(detect_tracked_hooks(&root).is_empty());
        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(matches!(err, CliError::HookFailed { .. }), "{err:?}");
        assert!(!root.join("evil.txt").exists());
    }
}
