use std::fs;

use pqvcs_cli_core::test_env::EnvGuard;
use pqvcs_cli_engine::commands::ext_tool::{
    detect_installed_preset, write_private_file, TempToolDir,
};

#[test]
fn detect_installed_preset_finds_executable_preset_on_path() {
    let mut env = EnvGuard::new();
    let empty = TempToolDir::create("ord-preset-empty").unwrap();
    env.set("PATH", empty.path());
    assert_eq!(detect_installed_preset(), None);

    let bin = TempToolDir::create("ord-preset-bin").unwrap();
    #[cfg(windows)]
    let fake_code = bin.path().join("code.cmd");
    #[cfg(not(windows))]
    let fake_code = bin.path().join("code");
    write_private_file(&fake_code, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_code, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    env.set("PATHEXT", ".CMD;.EXE;.BAT");
    env.set("PATH", bin.path());

    assert_eq!(detect_installed_preset(), Some("code"));
}

#[cfg(windows)]
#[test]
fn detect_installed_preset_skips_extensionless_posix_shim_and_finds_cmd_on_windows() {
    let mut env = EnvGuard::new();
    let bin = TempToolDir::create("ord-preset-win").unwrap();
    // Extensionless POSIX shim (like VS Code's `bin/code`) must be ignored on Windows.
    write_private_file(&bin.path().join("code"), b"#!/bin/sh\nexit 0\n").unwrap();

    env.set("PATH", bin.path());
    env.set("PATHEXT", ".CMD;.EXE;.BAT");
    assert_eq!(detect_installed_preset(), None);

    // Once `code.cmd` is present, preset detection finds `"code"`.
    write_private_file(&bin.path().join("code.cmd"), b"@echo off\r\n").unwrap();
    assert_eq!(detect_installed_preset(), Some("code"));
}
