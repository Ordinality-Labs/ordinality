#![allow(unused_imports)]
use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_engine::commands::difftool::{
    build_launch_spec, resolve_effective_tool, run_diff_tool, validate_tool_cmd, DiffPaths,
    DIFFTOOL_ENV,
};
use pqvcs_cli_engine::commands::ext_tool::{write_private_file, TempToolDir, PRESET_NAMES};
use std::ffi::OsString;
use std::path::PathBuf;

fn sample_paths() -> DiffPaths {
    DiffPaths {
        left: PathBuf::from("/tmp/d/left.rs"),
        right: PathBuf::from("/tmp/d/right.rs"),
    }
}

#[test]
fn all_builtin_presets_build_expected_two_way_arguments() {
    let p = sample_paths();
    for name in PRESET_NAMES {
        let spec = build_launch_spec(name, None, &p).unwrap();
        assert_eq!(spec.program, OsString::from(name));
        assert!(spec.args.contains(&p.left.as_os_str().to_os_string()));
        assert!(spec.args.contains(&p.right.as_os_str().to_os_string()));
    }
}

#[test]
fn env_template_substitutes_two_way_placeholders() {
    let p = sample_paths();
    let spec = build_launch_spec(
        "custom",
        Some(r#""/my tools/diff" --old=$LOCAL --new=$REMOTE"#),
        &p,
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("/my tools/diff"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("--old=/tmp/d/left.rs"),
            OsString::from("--new=/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn env_template_without_placeholders_appends_left_and_right() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("/usr/local/bin/mydiff"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("/usr/local/bin/mydiff"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/d/left.rs"),
            OsString::from("/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn env_selector_can_name_a_builtin_preset() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("meld"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("meld"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/d/left.rs"),
            OsString::from("/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn unknown_tool_returns_actionable_error() {
    let p = sample_paths();
    let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
    assert!(matches!(err, CliError::DiffTool(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("vimdiff"), "{msg}");
    assert!(msg.contains("ORD_DIFFTOOL"), "{msg}");
    let diag = err.diagnostic();
    let hint = diag.hint.as_deref().unwrap_or("");
    assert!(hint.contains("--tool"), "{hint}");
    assert!(hint.contains("ORD_DIFFTOOL"), "{hint}");
    assert!(!hint.contains("ord resolve --list"), "{hint}");
}

#[test]
fn difftool_errors_emit_diff_tool_diagnostic_never_resolve_list() {
    let p = sample_paths();
    for err in [
        build_launch_spec("", None, &p).unwrap_err(),
        build_launch_spec("custom", None, &p).unwrap_err(),
        build_launch_spec("custom", Some("\"unterminated"), &p).unwrap_err(),
        run_diff_tool(
            "custom",
            Some("definitely-missing-ord-difftool-xyz $LOCAL $REMOTE"),
            b"src/lib.rs",
            b"old\n",
            b"new\n",
        )
        .unwrap_err(),
    ] {
        assert!(matches!(err, CliError::DiffTool(_)), "{err:?}");
        let rendered = err.diagnostic().render_terminal();
        assert!(rendered.contains("--tool"), "{rendered}");
        assert!(rendered.contains("ORD_DIFFTOOL"), "{rendered}");
        assert!(!rendered.contains("ord resolve --list"), "{rendered}");
    }

    // Non-zero exit from diff tool also returns CliError::DiffTool with diff-tool hint.
    let tmp = TempToolDir::create("ord-diff-exit").unwrap();
    #[cfg(windows)]
    let script = tmp.path().join("fail-diff.cmd");
    #[cfg(not(windows))]
    let script = tmp.path().join("fail-diff.sh");
    #[cfg(windows)]
    write_private_file(&script, b"@echo off\r\nexit /b 7\r\n").unwrap();
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        write_private_file(&script, b"#!/bin/sh\nexit 7\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let template = format!("\"{}\" $LOCAL $REMOTE", script.display());
    let err = run_diff_tool("custom", Some(&template), b"src/lib.rs", b"a\n", b"b\n").unwrap_err();
    assert!(
        matches!(err, CliError::DiffTool(ref msg) if msg.contains("exit status 7")),
        "{err:?}"
    );
    let rendered = err.diagnostic().render_terminal();
    assert!(rendered.contains("ORD_DIFFTOOL"), "{rendered}");
    assert!(!rendered.contains("ord resolve --list"), "{rendered}");
}

#[cfg(windows)]
#[test]
fn run_diff_tool_dispatches_ps1_via_powershell_and_reports_missing_interpreter() {
    let tmp = TempToolDir::create("ord-diff-ps1").unwrap();
    let script = tmp.path().join("diff-wrapper.ps1");
    let report = tmp.path().join("seen.txt");
    let ps1_body = format!(
        "param($l, $r)\r\nSet-Content -NoNewline -Path '{}' -Value ((Get-Content -Raw $l) + '|' + (Get-Content -Raw $r))\r\nexit 0\r\n",
        report.display()
    );
    write_private_file(&script, ps1_body.as_bytes()).unwrap();
    let template = format!("\"{}\" $LOCAL $REMOTE", script.display());

    // 1. Missing PowerShell interpreter propagates a clear CliError::DiffTool error.
    {
        let empty = TempToolDir::create("ord-diff-no-ps").unwrap();
        let mut env = EnvGuard::new();
        env.set("PATH", empty.path());
        let err =
            run_diff_tool("custom", Some(&template), b"a.txt", b"left", b"right").unwrap_err();
        assert!(
            matches!(
                err,
                CliError::DiffTool(ref msg)
                    if msg.contains("pwsh") && msg.contains("powershell")
            ),
            "expected missing PowerShell DiffTool error, got {err:?}"
        );
    }

    // 2. With PowerShell on PATH, `.ps1` wrapper runs cleanly and receives both paths.
    run_diff_tool("custom", Some(&template), b"a.txt", b"left", b"right").unwrap();
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "left|right");
}

#[test]
fn resolve_effective_tool_follows_cli_env_pref_precedence() {
    let mut env = EnvGuard::new();
    env.remove(DIFFTOOL_ENV);

    assert_eq!(resolve_effective_tool(None, None, None), None);
    assert_eq!(
        resolve_effective_tool(None, Some("meld"), None),
        Some(("meld".to_owned(), None))
    );
    assert_eq!(
        resolve_effective_tool(None, Some("custom"), Some("mydiff $LOCAL $REMOTE")),
        Some((
            "custom".to_owned(),
            Some("mydiff $LOCAL $REMOTE".to_owned())
        ))
    );

    env.set(DIFFTOOL_ENV, "envdiff $LOCAL $REMOTE");
    assert_eq!(
        resolve_effective_tool(None, Some("meld"), Some("mydiff $LOCAL $REMOTE")),
        Some(("env".to_owned(), Some("envdiff $LOCAL $REMOTE".to_owned())))
    );
    assert_eq!(
        resolve_effective_tool(Some("vimdiff"), Some("meld"), None),
        Some((
            "vimdiff".to_owned(),
            Some("envdiff $LOCAL $REMOTE".to_owned())
        ))
    );

    assert!(validate_tool_cmd("mydiff $LOCAL $REMOTE").is_ok());
    assert!(validate_tool_cmd("   ").is_err());
}
