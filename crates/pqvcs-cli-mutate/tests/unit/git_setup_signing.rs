use std::fs;
use std::path::PathBuf;
use std::process::Command;

use pqvcs_cli_mutate::commands::git::setup_signing::{
    setup_signing, SetupSigningArgs, SetupSigningFormat,
};
use pqvcs_cli_runtime::RunContext;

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
