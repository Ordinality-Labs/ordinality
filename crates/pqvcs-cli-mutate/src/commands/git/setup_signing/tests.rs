use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::commands::RunContext;
use crate::CliError;

#[cfg(unix)]
use super::ensure_ssh_keypair;
use super::{
    default_ssh_key_path, detect_pqvcs_sign_program, resolve_actual_file_name, setup_signing,
    SetupSigningArgs, SetupSigningFormat,
};

#[test]
fn setup_signing_dry_run_and_apply_configures_local_git_repo() {
    let tmp = std::env::temp_dir().join(format!("ord-setup-signing-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let init = Command::new("git")
        .current_dir(&tmp)
        .args(["init", "-b", "main"])
        .output()
        .expect("git init");
    assert!(init.status.success());

    let ssh_key = tmp.join("keys").join("id_ed25519");
    let allowed = tmp.join("keys").join("allowed_signers");
    let ctx = RunContext::resolve(std::slice::from_ref(&tmp), None).unwrap();

    // Dry run does not create files.
    let dry_args = SetupSigningArgs {
        global: false,
        dry_run: true,
        ssh_key: Some(ssh_key.clone()),
        allowed_signers: Some(allowed.clone()),
        principal: Some("alice@example.test".to_owned()),
        program: Some(PathBuf::from("/usr/local/bin/pqvcs-sign")),
        format: SetupSigningFormat::Dual,
    };
    setup_signing(&dry_args, &ctx).expect("dry run succeeds");
    assert!(!ssh_key.exists());

    // Real run generates Ed25519 key, writes allowed_signers, and configures git.
    let apply_args = SetupSigningArgs {
        dry_run: false,
        ..dry_args
    };
    setup_signing(&apply_args, &ctx).expect("setup_signing succeeds");
    assert!(ssh_key.is_file());
    assert!(tmp.join("keys").join("id_ed25519.pub").is_file());
    assert!(allowed.is_file());

    let fmt_out = Command::new("git")
        .current_dir(&tmp)
        .args(["config", "--get", "gpg.format"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&fmt_out.stdout).trim(), "ssh");

    let prog_out = Command::new("git")
        .current_dir(&tmp)
        .args(["config", "--get", "gpg.ssh.program"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&prog_out.stdout).trim(),
        "/usr/local/bin/pqvcs-sign"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn setup_signing_dry_run_fails_when_ord_git_is_invalid() {
    let tmp =
        std::env::temp_dir().join(format!("ord-setup-signing-bad-git-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let ctx = RunContext::resolve(std::slice::from_ref(&tmp), None).unwrap();

    let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
    env.set("ORD_GIT", "/nonexistent/git-binary-that-must-fail");

    let args_without_principal = SetupSigningArgs {
        global: false,
        dry_run: true,
        ssh_key: Some(tmp.join("id_ed25519")),
        allowed_signers: Some(tmp.join("allowed_signers")),
        principal: None,
        program: Some(PathBuf::from("/usr/local/bin/pqvcs-sign")),
        format: SetupSigningFormat::Ssh,
    };
    let err = setup_signing(&args_without_principal, &ctx).unwrap_err();
    assert!(
        matches!(err, CliError::Git { ref command, status: None, .. } if command == "git"),
        "expected Git unavailability error without --principal, got {err:?}"
    );

    let args_with_principal = SetupSigningArgs {
        principal: Some("alice@example.test".to_owned()),
        ..args_without_principal
    };
    let err = setup_signing(&args_with_principal, &ctx).unwrap_err();
    assert!(
        matches!(err, CliError::Git { ref command, status: None, .. } if command == "git"),
        "expected Git unavailability error with --principal, got {err:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn default_ssh_key_path_uses_env_overrides_and_skips_empty_values() {
    let tmp = std::env::temp_dir().join(format!("ord-setup-signing-home-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let ctx = RunContext::resolve(std::slice::from_ref(&tmp), None).unwrap();

    let home_dir = tmp.join("home");
    let profile_dir = tmp.join("profile");

    {
        let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
        env.set("HOME", &home_dir);
        env.set("USERPROFILE", &profile_dir);
        let path = default_ssh_key_path(&ctx).unwrap();
        assert_eq!(path, home_dir.join(".ssh").join("ordinality_ed25519"));
    }

    {
        let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
        env.set("HOME", "");
        env.set("USERPROFILE", &profile_dir);
        let path = default_ssh_key_path(&ctx).unwrap();
        assert_eq!(path, profile_dir.join(".ssh").join("ordinality_ed25519"));
    }

    {
        let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
        env.set("HOME", "");
        env.set("USERPROFILE", "");
        let err = default_ssh_key_path(&ctx).unwrap_err();
        assert!(matches!(err, CliError::GitData(_)));
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn detect_pqvcs_sign_program_resolves_from_path() {
    let tmp = std::env::temp_dir().join(format!("ord-setup-signing-prog-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let bin_dir = tmp.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let fake_name = if cfg!(windows) {
        "pqvcs-sign.exe"
    } else {
        "pqvcs-sign"
    };
    let fake_bin = bin_dir.join(fake_name);
    fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
    env.set("PATH", &bin_dir);
    #[cfg(windows)]
    env.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    let resolved = detect_pqvcs_sign_program(Some(Path::new("pqvcs-sign")), &tmp);
    assert_eq!(resolved, fake_bin);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn resolve_actual_file_name_normalizes_case_mismatch_and_preserves_parent() {
    let tmp = std::env::temp_dir().join(format!("ord-setup-signing-casing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let bin_dir = tmp.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let actual = bin_dir.join("pqvcs-sign.exe");
    fs::write(&actual, b"stub").unwrap();

    // Uppercase PATHEXT-style suffix resolves to the actual directory entry casing
    // while keeping the exact parent directory path untouched.
    assert_eq!(
        resolve_actual_file_name(&bin_dir.join("pqvcs-sign.EXE")),
        actual
    );
    // Exact match returns unchanged.
    assert_eq!(resolve_actual_file_name(&actual), actual);
    // Missing file or missing parent falls back to the input path.
    let missing = bin_dir.join("does-not-exist.EXE");
    assert_eq!(resolve_actual_file_name(&missing), missing);
    let missing_dir = tmp.join("no-such-dir").join("pqvcs-sign.EXE");
    assert_eq!(resolve_actual_file_name(&missing_dir), missing_dir);

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn ensure_ssh_keypair_rejects_existing_key_with_broad_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = std::env::temp_dir().join(format!("ord-setup-signing-perms-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let key_path = tmp.join("id_ed25519");
    let pub_path = tmp.join("id_ed25519.pub");
    fs::write(&key_path, "dummy-private-key\n").unwrap();
    fs::write(
        &pub_path,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test@example.test\n",
    )
    .unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

    let err = ensure_ssh_keypair(&key_path, "test@example.test").unwrap_err();
    assert!(
        matches!(
            err,
            CliError::KeyStore(pqvcs_keystore::KeyStoreError::Permissions { ref path })
                if path == &key_path
        ),
        "expected KeyStoreError::Permissions, got {err:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}
